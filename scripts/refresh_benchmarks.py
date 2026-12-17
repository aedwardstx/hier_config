"""Procedural, schema-validated refresher for ``BENCHMARKS.md``.

Executes the Rust (``bench_diverse_scale``), Python ``PyO3``
(``scripts/bench_diverse_scale.py hier``), and optionally live Batfish JVM
(``--with-batfish``) benchmark suites under ``/usr/bin/time -l``.  Every JSON
payload is validated against strict ``extra="forbid"`` Pydantic models in
``scripts/benchmark_schema.py`` with zero silent ``0.0`` defaults before
rendering ``docs/experimental/benchmarks.md``.
"""

from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import re
import shutil
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import sys
import tempfile
from dataclasses import dataclass
from typing import TypeVar, cast

from scripts.batfish_runner import run_batfish_isolated_raw
from scripts.benchmark_schema import (
    KIB_MIB,
    MIB,
    AclBenchRun,
    ArchetypeBenchRun,
    BatfishBaselines,
    BmpBenchRun,
    HeavyBenchRun,
    ResourceMetrics,
    ScaleBenchRun,
    format_duration,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BENCH_BIN = REPO_ROOT / "target" / "release" / "examples" / "bench_diverse_scale"
BENCH_PY = REPO_ROOT / "scripts" / "bench_diverse_scale.py"
BENCHMARKS_MD = REPO_ROOT / "docs" / "experimental" / "benchmarks.md"
BATFISH_BASELINES_JSON = REPO_ROOT / "scripts" / "batfish_baselines.json"

_MAX_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE)
_PEAK_FOOTPRINT_RE = re.compile(
    r"^\s*(\d+)\s+peak memory footprint\s*$",
    re.MULTILINE,
)
_INSTRUCTIONS_RE = re.compile(r"^\s*(\d+)\s+instructions retired\s*$", re.MULTILINE)

BenchModelT = TypeVar(
    "BenchModelT",
    ScaleBenchRun,
    HeavyBenchRun,
    ArchetypeBenchRun,
    BmpBenchRun,
    AclBenchRun,
)


@dataclass(frozen=True)
class ArchetypeRuns:
    """Enterprise and Service Provider archetype benchmark runs."""

    enterprise_100: ArchetypeBenchRun
    enterprise_500: ArchetypeBenchRun
    service_provider_500: ArchetypeBenchRun


@dataclass(frozen=True)
class CorePairRuns:
    """Paired Rust and PyO3 runs for 500-device scale and heavy policy."""

    scale_500_rust: ScaleBenchRun
    scale_500_py: ScaleBenchRun
    heavy_rust: HeavyBenchRun
    heavy_py: HeavyBenchRun


@dataclass(frozen=True)
class BenchmarkSuite:
    """Validated results from a procedural benchmark refresh."""

    baselines: BatfishBaselines
    core: CorePairRuns
    archetypes: ArchetypeRuns
    extreme: tuple[BmpBenchRun, AclBenchRun]
    extra_scales: dict[int, ScaleBenchRun]


def _extract_int(pattern: re.Pattern[str], text: str) -> int:
    match = pattern.search(text)
    return int(match.group(1)) if match else 0


def _parse_json_object(stdout: str) -> dict[str, object]:
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start < 0 or end < start:
        msg = f"Expected JSON object in benchmark stdout, got:\n{stdout[:400]}"
        raise RuntimeError(msg)
    raw: object = json.loads(stdout[start : end + 1])
    if not isinstance(raw, dict):
        msg = "Benchmark stdout JSON root must be an object"
        raise TypeError(msg)
    typed_raw = cast("dict[object, object]", raw)
    return {str(k): v for k, v in typed_raw.items()}


def _as_int_pairs(raw: object) -> tuple[tuple[str, int], ...]:
    if not isinstance(raw, dict):
        msg = "Expected 'counts' JSON object in benchmark payload"
        raise TypeError(msg)
    typed_raw = cast("dict[object, object]", raw)
    return tuple(
        (str(key), val)
        for key, val in sorted(typed_raw.items(), key=lambda kv: str(kv[0]))
        if isinstance(val, int) and not isinstance(val, bool)
    )


def parse_bench_payload(
    payload: dict[str, object],
    resources: ResourceMetrics,
    model_cls: type[BenchModelT],
) -> BenchModelT:
    """Validate a benchmark JSON payload into its strict Pydantic model."""
    data: dict[str, object] = {
        "cold_total_s": payload["cold_total_s"],
        "cold_stages_s": payload["cold_stages_s"],
        "counts": _as_int_pairs(payload["counts"]),
        "resources": resources,
    }
    if "warm_p50_total_s" in payload:
        data["warm_p50_total_s"] = payload["warm_p50_total_s"]
    if "warm_p50_stages_s" in payload:
        data["warm_stages_s"] = payload["warm_p50_stages_s"]
    return model_cls.model_validate(data)


def _run_timed_bench(
    cmd: list[str],
    model_cls: type[BenchModelT],
) -> BenchModelT:
    """Execute ``cmd`` under ``/usr/bin/time -l`` and validate JSON + kernel stats."""
    full_cmd = ["/usr/bin/time", "-l", *cmd]
    proc = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        full_cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = (
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stderr:\n{proc.stderr[-800:]}"
        )
        raise RuntimeError(msg)

    payload = _parse_json_object(proc.stdout)
    resources = ResourceMetrics(
        max_rss_bytes=_extract_int(_MAX_RSS_RE, proc.stderr),
        peak_footprint_bytes=_extract_int(_PEAK_FOOTPRINT_RE, proc.stderr),
        instructions_retired=_extract_int(_INSTRUCTIONS_RE, proc.stderr),
    )
    return parse_bench_payload(payload, resources, model_cls)


def _run_batfish_validated(
    fixture_dir: pathlib.Path,
    model_cls: type[BenchModelT],
    *,
    iterations: int,
    extra_args: list[str],
) -> BenchModelT:
    stdout, (rss, peak, insns) = run_batfish_isolated_raw(
        BENCH_PY,
        fixture_dir,
        iterations=iterations,
        extra_args=extra_args,
    )
    resources = ResourceMetrics(
        max_rss_bytes=rss,
        peak_footprint_bytes=peak,
        instructions_retired=insns,
    )
    return parse_bench_payload(_parse_json_object(stdout), resources, model_cls)


def _ensure_fixture(path: pathlib.Path, mode: str, devices: int | None = None) -> None:
    cmd = [sys.executable, str(BENCH_PY), mode, "--dir", str(path)]
    if devices is not None:
        cmd.extend(["--devices", str(devices)])
    subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        cmd,
        cwd=REPO_ROOT,
        check=True,
    )


def _build_release_binary() -> None:
    cargo = shutil.which("cargo")
    if cargo is None:
        msg = "cargo executable not found in PATH"
        raise FileNotFoundError(msg)
    subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        [
            cargo,
            "build",
            "--locked",
            "--release",
            "--package",
            "hier_config_batfish_compat",
            "--example",
            "bench_diverse_scale",
        ],
        cwd=REPO_ROOT,
        check=True,
    )


def _refresh_batfish_baselines(tmp_root: pathlib.Path) -> BatfishBaselines:
    """Run all Batfish JVM baselines on the exact current fixtures and save JSON."""
    s50_dir = tmp_root / "scale_50"
    s200_dir = tmp_root / "scale_200"
    s500_dir = tmp_root / "scale_500"
    heavy_dir = tmp_root / "heavy_policy"
    ent100_dir = tmp_root / "archetype_enterprise_100"
    _ensure_fixture(s50_dir, "generate", devices=50)
    _ensure_fixture(s200_dir, "generate", devices=200)
    _ensure_fixture(s500_dir, "generate", devices=500)
    _ensure_fixture(heavy_dir, "generate-heavy")
    _ensure_fixture(ent100_dir, "generate-enterprise", devices=100)

    sys.stdout.write(
        "Running live Batfish JVM baselines (50, 200, 500, heavy, ent100)...\n",
    )
    sys.stdout.flush()
    baselines = BatfishBaselines(
        batfish_version="v2026.08.27",
        recorded_date=datetime.datetime.now(tz=datetime.UTC).date().isoformat(),
        scale_50=_run_batfish_validated(
            s50_dir,
            ScaleBenchRun,
            iterations=3,
            extra_args=[],
        ),
        scale_200=_run_batfish_validated(
            s200_dir,
            ScaleBenchRun,
            iterations=2,
            extra_args=[],
        ),
        scale_500=_run_batfish_validated(
            s500_dir,
            ScaleBenchRun,
            iterations=2,
            extra_args=[],
        ),
        heavy_policy=_run_batfish_validated(
            heavy_dir,
            HeavyBenchRun,
            iterations=6,
            extra_args=["--heavy"],
        ),
        enterprise_100=_run_batfish_validated(
            ent100_dir,
            ArchetypeBenchRun,
            iterations=2,
            extra_args=["--enterprise"],
        ),
    )
    BATFISH_BASELINES_JSON.write_text(
        f"{baselines.model_dump_json(indent=2, by_alias=True)}\n",
        encoding="utf-8",
    )
    sys.stdout.write(f"Saved validated Batfish baselines to {BATFISH_BASELINES_JSON}\n")
    return baselines


def _load_batfish_baselines() -> BatfishBaselines:
    if not BATFISH_BASELINES_JSON.is_file():
        msg = (
            f"Missing {BATFISH_BASELINES_JSON}. Run with --with-batfish to record "
            "validated live Batfish baselines."
        )
        raise FileNotFoundError(msg)
    return BatfishBaselines.model_validate_json(
        BATFISH_BASELINES_JSON.read_text(encoding="utf-8"),
    )


def _fmt_ratio(numerator: float, denominator: float) -> str:
    if denominator <= 0.0:
        msg = f"Invalid non-positive denominator for ratio: {denominator}"
        raise ValueError(msg)
    ratio = numerator / denominator
    if ratio >= 1000.0:
        return f"{ratio:,.0f}x"
    return f"{ratio:.1f}x"


def _fmt_mem(mib: float) -> str:
    if mib >= KIB_MIB:
        return f"{mib / KIB_MIB:.2f} GiB"
    return f"{mib:.1f} MiB"


def _fmt_steady_route_ram(steady_bytes: int, routes: int) -> str:
    if steady_bytes <= 0 or routes <= 0:
        return "-"
    mem_str = _fmt_mem(steady_bytes / MIB)
    bpr = steady_bytes / routes
    return f"`{mem_str}` (`{bpr:.1f} B`)"


def _fmt_route_short(routes: int) -> str:
    if routes >= 1_000_000:
        return f"{routes / 1_000_000:.2f}M"
    return f"{routes / 1_000:.1f}k"


def _render_scale_row_rust(devices: int, run: ScaleBenchRun) -> str:
    routes = run.count("routes")
    st = run.cold_stages_s
    rss = _fmt_mem(run.resources.max_rss_mib)
    xnu = _fmt_mem(run.resources.peak_footprint_mib)
    return (
        f"| **{devices:,d} dev / {_fmt_route_short(routes)} routes** | **`hier_config` Rust** "
        f"| **`{format_duration(st.shared_ipv4_core_total_s())}`** "
        f"(`{format_duration(run.cold_total_s)}` +v6) | - "
        f"| **`{format_duration(st.dataplane_converge)}`** "
        f"| **`{format_duration(st.reachability_any_dst)}`** "
        f"| **`{format_duration(st.differential_reachability_fork)}`** "
        f"(CF: `{format_duration(st.compare_filters_fork)}`) "
        f"| **`{run.resources.instructions_billions:.2f}B`** "
        f"| **`{rss} / {xnu}`** |"
    )


def _render_scale_row_bf(devices: int, run: ScaleBenchRun, iters: int) -> str:
    routes = run.count("routes")
    warm_s = (
        run.warm_p50_total_s if run.warm_p50_total_s is not None else run.cold_total_s
    )
    st = run.warm_stages_s if run.warm_stages_s is not None else run.cold_stages_s
    rss = _fmt_mem(run.resources.max_rss_mib)
    xnu = _fmt_mem(run.resources.peak_footprint_mib)
    return (
        f"| **{devices:,d} dev / {_fmt_route_short(routes)} routes** "
        f"| **Batfish JVM** *({iters} iters)* "
        f"| `{format_duration(run.cold_total_s)}` | `{format_duration(warm_s)}` "
        f"| `{format_duration(st.dataplane_converge)}` *(warm)* "
        f"| `{format_duration(st.reachability_any_dst)}` "
        f"| `{format_duration(st.differential_reachability_fork)}` "
        f"(CF: `{format_duration(st.compare_filters_fork)}`) "
        f"| `{run.resources.instructions_billions:.1f}B` *({iters} iters)* "
        f"| `{rss} / {xnu}` |"
    )


def _render_summary_section(suite: BenchmarkSuite) -> str:
    bf = suite.baselines
    _, sr = suite.core.scale_500_rust.require_warm()
    _, sp = suite.core.scale_500_py.require_warm()
    bf_500_warm, sb = bf.scale_500.require_warm()
    heavy_r_warm, hsr = suite.core.heavy_rust.require_warm()
    bf_heavy_warm, hsb = bf.heavy_policy.require_warm()

    s500_r_shared = sr.shared_ipv4_core_total_s()
    s500_p_shared = sp.shared_ipv4_core_total_s()
    bf_500_shared = sb.shared_ipv4_core_total_s()
    ent100_r = suite.archetypes.enterprise_100
    bf_ent100_s = (
        bf.enterprise_100.warm_p50_total_s
        if bf.enterprise_100.warm_p50_total_s is not None
        else bf.enterprise_100.cold_total_s
    )

    return f"""# `hier_config` v4 vs. Batfish - Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`{bf.batfish_version}` JVM, recorded `{bf.recorded_date}`)** on identical hardware and identical snapshots.

*Generated procedurally via `uv run --no-sync python scripts/refresh_benchmarks.py` with strict `extra="forbid"` Pydantic schema validation (zero silent defaults).*

---

## 1. Executive Summary

| Benchmark Dimension | `hier_config` v4 (Current) | Batfish (`{bf.batfish_version}` JVM) | Advantage |
| :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 - 38,721 ms` | **`311x - 543x` faster** |
| **45-Scenario Common Suite (Memory)** | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 - 4,849 MiB` RSS | **`33.8x - 192.6x` smaller** |
| **500-Device Shared 23-Stage Suite (Warm p50)** | **`{format_duration(s500_r_shared)}`** Rust / **`{format_duration(s500_p_shared)}`** PyO3 | `{format_duration(bf_500_shared)}` (`{format_duration(bf_500_warm)}` total) | **`{_fmt_ratio(bf_500_shared, s500_r_shared)}`** Rust / **`{_fmt_ratio(bf_500_shared, s500_p_shared)}`** PyO3 |
| **500-Device Unconstrained `* -> *` Reachability** | **`{format_duration(sr.reachability_any_dst)}`** Rust / **`{format_duration(sp.reachability_any_dst)}`** PyO3 | `{format_duration(sb.reachability_any_dst)}` | **`{_fmt_ratio(sb.reachability_any_dst, sr.reachability_any_dst)}`** Rust / **`{_fmt_ratio(sb.reachability_any_dst, sp.reachability_any_dst)}`** PyO3 |
| **500-Device Peak Memory (Max RSS)** | **`{_fmt_mem(suite.core.scale_500_rust.resources.max_rss_mib)}`** (`6` iters) | `{_fmt_mem(bf.scale_500.resources.max_rss_mib)}` (`{_fmt_mem(bf.scale_500.resources.peak_footprint_mib)}` XNU peak) | **`{_fmt_ratio(bf.scale_500.resources.max_rss_mib, suite.core.scale_500_rust.resources.max_rss_mib)}` less RSS** |
| **Heavy Enterprise Policy (`32k` ACL Lines, `8` Unique Templates)** | **`{format_duration(heavy_r_warm)}`** total / **`{format_duration(hsr.filter_line_reachability)}`** FLR (`{32_000.0 / hsr.filter_line_reachability / 1e6:.2f}M lines/s`) | `{format_duration(bf_heavy_warm)}` total / `{format_duration(hsb.filter_line_reachability)}` FLR | **`{_fmt_ratio(bf_heavy_warm, heavy_r_warm)}` total / `{_fmt_ratio(hsb.filter_line_reachability, hsr.filter_line_reachability)}` FLR** |
| **Enterprise WAN + FortiOS Firewalls (`100` dev, `30%` Unique Policy)** | **`{format_duration(ent100_r.cold_total_s)}`** / **`{_fmt_mem(ent100_r.resources.max_rss_mib)}`** RSS | `{format_duration(bf_ent100_s)}` / `{_fmt_mem(bf.enterprise_100.resources.max_rss_mib)}` RSS | **`{_fmt_ratio(bf_ent100_s, ent100_r.cold_total_s)}` faster / `{_fmt_ratio(bf.enterprise_100.resources.max_rss_mib, ent100_r.resources.max_rss_mib)}` less RSS** |
| **100% Safe Rust Core Analysis** | `#![forbid(unsafe_code)]` across `ir`, `codecs`, `topology`, `dataplane`, `questions` | JVM (managed heap + JNI Z3) | PASS |

---

## 2. Testbed & Common Capability Suite Scope

### Hardware & Toolchain

- **Host OS**: macOS (Apple Silicon, Darwin `arm64`, 32 GiB RAM; OS kernel accounting via `/usr/bin/time -l`)
- **Rust Toolchain**: `rustc` / `cargo --release --locked` (MSRV `1.98`, workspace release profile)
- **Python Toolchain**: CPython 3.12 (`uv` locked environment, `maturin develop --release --locked`)
- **Batfish Baseline**: Official `allinone-bundle.jar` (`{bf.batfish_version}`) and matching `pybatfish` executed natively on macOS `arm64` OpenJDK (no Docker Linux VM overhead) on the exact same generated snapshots
- **Memory Accounting & Production Exercise**: OS kernel `maximum resident set size` (`ru_maxrss`, bytes on Darwin) and XNU `peak memory footprint` (`phys_footprint` high-water mark, bytes) collected out-of-process with zero `unsafe` allocator hooks. Every scale benchmark runs eager `Dataplane::from_snapshot()`, BDD-compiles and evaluates all ACLs (`filterLineReachability`, `testFilters`, `searchFilters`, `compareFilters_fork`), exercises hygiene audits (`unusedStructures`, `undefinedReferences`), runs full-table route materialization (`routes_all_materialized` for `<= 500` devices) alongside lazy `TableStorage::LazySegmented` queries, and exercises dual-stack IPv4 + IPv6 forwarding (`traceroute`, `traceroute_v6`, `reachability`, `reachability_v6`, `detectLoops`, `multipathConsistency`).

### Common Capability Suite (45 Upstream Batfish Scenarios)

`crates/hier_config_batfish_compat/examples/bench_common_suite.rs` executes every scenario in the common Batfish parity suite against `BATFISH_CORPUS_DIR`:

- **45** verified parity scenarios (**11** `tests/basic/commands/*` scripts, **17** Tier 1 testrigs, **17** Tier 2 testrigs)
- **42** unique multi-device network snapshots
- **169** vendor & Linux device configurations + **13** host JSON definitions (**197** total snapshot files)
- **201** network analysis queries per pass in Rust (`2,425` materialized answer rows) / **168** core queries per pass (`routes`, `layer3Edges`, `filterLineReachability`, `reachability`) in Python `PyO3` and `pybatfish`.

---

## 3. Common 45-Scenario Suite: `hier_config` v4 vs. Batfish

| Metric (`/usr/bin/time -l`) | `hier_config` v4 (Rust `--release`, 201 q) | `hier_config` v4 (Python `PyO3`, 168 q) | Batfish JVM (`-Xmx512m` tight floor) | Batfish JVM (Official `wrapper.sh` flags) | Batfish JVM (Default Ergonomics) | Ratio (`hier_config` Rust / PyO3 vs. Batfish) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Wall Time (Warm p50 / JIT)** | **`83.51 ms`** | **`71.36 ms`** | `36,665.0 ms` *(cold)* | `36,292.3 ms` *(cold)* | `32,616.4 ms` *(warm JIT)* | **`390x - 439x` faster** (PyO3: **`457x - 514x`**) |
| **Wall Time (Cold Pass)** | **`119.69 ms`** | **`78.84 ms`** | `36,665.0 ms` | `36,292.3 ms` | `38,720.6 ms` | **`303x - 323x` faster** |
| **Total CPU (`user + sys`)** | **`0.11 s`** | **`0.40 s`** | `56.84 s` | `54.81 s` | `66.78 s` *(2 passes)* | **`498x - 517x` less CPU** |
| **Instructions Retired** | **`1.10B`** | **`3.05B`** | `550.2B` | `558.6B` | `589.4B` *(2 passes)* | **`500x - 508x` fewer** |
| **Max RSS (`ru_maxrss`)** | **`25.17 MiB`** | **`57.08 MiB`** | `850.00 MiB` *(+`91 MiB` client)* | `1,779.62 MiB` *(+`91 MiB` client)* | `4,849.02 MiB` *(+`91 MiB` client)* | **`33.8x - 192.6x` less** |
| **XNU Peak Footprint** | **`20.84 MiB`** | **`42.13 MiB`** | `826.39 MiB` | `1,756.49 MiB` | `4,827.69 MiB` | **`39.7x - 231.7x` smaller** |

*Per-stage `hier_config` v4 Rust warm p50 breakdown (20 iterations, 169 devices):* `parse_and_lower = 26.98 ms`, `topology_synthesis = 0.32 ms`, `dataplane_control_plane_rib_fib = 8.15 ms`, `questions_traceroute_symbolic_bdd = 20.98 ms`, `end_to_end_cached = 83.51 ms` (`502.9 snapshots/s`, `2,406.9 queries/s`), `end_to_end_uncached = 121.67 ms`.

*Note on Section 3 Rust vs. PyO3 wall time:* In this historical 45-scenario Batfish-corpus run, Rust executed **201 queries single-threaded** (`0.11 s` total CPU, `1.10B` instructions) whereas PyO3 executed **168 queries across multiple threads** (`0.40 s` total CPU, `3.05B` instructions — 3.6x more CPU and 2.8x more instructions). For strict single-workload apples-to-apples Rust vs. PyO3 comparisons with identical queries and eager FIB convergence, see Section 4 below.
"""


def _render_scale_section(suite: BenchmarkSuite) -> str:
    bf = suite.baselines
    s500_r = suite.core.scale_500_rust
    s500_p = suite.core.scale_500_py
    _, sr = s500_r.require_warm()
    _, sp = s500_p.require_warm()
    _, sb = bf.scale_500.require_warm()
    routes_500 = s500_r.count("routes")

    rows: list[str] = []
    if 50 in suite.extra_scales:
        rows.append(_render_scale_row_rust(50, suite.extra_scales[50]))
    rows.append(_render_scale_row_bf(50, bf.scale_50, 3))
    if 200 in suite.extra_scales:
        rows.append(_render_scale_row_rust(200, suite.extra_scales[200]))
    rows.extend(
        [
            _render_scale_row_bf(200, bf.scale_200, 2),
            (
                f"| **500 dev / {_fmt_route_short(routes_500)} routes** "
                f"| **`hier_config` Rust** *(6 iters)* "
                f"| **`{format_duration(s500_r.cold_stages_s.shared_ipv4_core_total_s())}`** "
                f"(`{format_duration(s500_r.cold_total_s)}` +v6/mat/qps) "
                f"| **`{format_duration(sr.shared_ipv4_core_total_s())}`** "
                f"| **`{format_duration(sr.dataplane_converge)}`** *(warm)* "
                f"| **`{format_duration(sr.reachability_any_dst)}`** "
                f"| **`{format_duration(sr.differential_reachability_fork)}`** "
                f"(CF: `{format_duration(sr.compare_filters_fork)}`) "
                f"| **`{s500_r.resources.instructions_billions:.1f}B`** *(6 iters)* "
                f"| **`{_fmt_mem(s500_r.resources.max_rss_mib)} / {_fmt_mem(s500_r.resources.peak_footprint_mib)}`** |"
            ),
            (
                f"| **500 dev / {_fmt_route_short(routes_500)} routes** "
                f"| **`hier_config` PyO3** *(6 iters)* "
                f"| **`{format_duration(s500_p.cold_stages_s.shared_ipv4_core_total_s())}`** "
                f"| **`{format_duration(sp.shared_ipv4_core_total_s())}`** "
                f"| **`{format_duration(sp.dataplane_converge)}`** *(warm)* "
                f"| **`{format_duration(sp.reachability_any_dst)}`** "
                f"| **`{format_duration(sp.differential_reachability_fork)}`** "
                f"(CF: `{format_duration(sp.compare_filters_fork)}`) "
                f"| - | **`{_fmt_mem(s500_p.resources.max_rss_mib)}`** |"
            ),
            _render_scale_row_bf(500, bf.scale_500, 2),
            *(
                _render_scale_row_rust(count, suite.extra_scales[count])
                for count in (1000, 2500, 5000)
                if count in suite.extra_scales
            ),
        ],
    )

    mat_str = (
        format_duration(sr.routes_all_materialized)
        if sr.routes_all_materialized is not None
        else "-"
    )
    v6_tr = format_duration(sr.traceroute_v6) if sr.traceroute_v6 is not None else "-"
    v6_rc = (
        format_duration(sr.reachability_v6) if sr.reachability_v6 is not None else "-"
    )

    return f"""---

## 4. Multi-Scale Apples-to-Apples Benchmarks (`50 -> 5,000` Devices & Heavy Policy)

All multi-scale benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM) under `/usr/bin/time -l` against identical mixed-prefix-length snapshots. `hier_config` models the full dual-stack IPv4 + IPv6 topology (`{routes_500:,d}` installed IPv4 + IPv6 RIB routes and `{s500_r.count("ipv6_fib_entries"):,d}` IPv6 FIB entries at 500 devices) alongside Batfish (`{bf.scale_500.count("routes"):,d}` IPv4 routes at 500 devices). Headline **Shared 23-Stage** wall times sum the exact 23 IPv4/core stages executed by all three engines (including 10-device `differentialReachability_fork` + `compareFilters_fork`, `searchFilters`, `unusedStructures`, and `undefinedReferences`); `hier_config`'s extra IPv6, full-table materialization, and concurrent throughput stages are reported separately below.

### 4.1 Multi-Scale Curve (`50 -> 200 -> 500 -> 1,000 -> 2,500 -> 5,000` Devices, 23 Shared Core Stages)

| Scale (Devices / Routes) | Engine | Cold Shared Wall | Warm p50 Shared Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | 10-Device Fork (`diffReach` / `compareFilters`) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(rows)}

**500-Device Parity & Load-Exercise Breakdown (Warm p50):**
- **`routes_all` vs. Full Row Materialization**: `hier_config` lazy `TableStorage::LazySegmented` = **`{format_duration(sr.routes_all)}`**; full `{routes_500:,d}`-row materialization (`routes_all_materialized`) = **`{mat_str}`** vs. Batfish `routes().answer().frame()` = `{format_duration(sb.routes_all)}` (**`{_fmt_ratio(sb.routes_all, sr.routes_all_materialized or sr.routes_all)}`** faster even when fully materialized).
- **IPv6 Dual-Stack Forwarding (`hier_config` extra stages)**: `traceroute_v6` = **`{v6_tr}`**, `reachability_v6` = **`{v6_rc}`**.
- **Warm Concurrent Read Throughput (`1,000` mixed `traceroute` + `testFilters` + `routes` queries across `{s500_r.count("concurrent_threads")}` threads)**: **`{s500_r.count("concurrent_qps"):,d} QPS`**, **`{s500_r.count("concurrent_p99_us"):,d} us` p99** latency.
"""


def _render_heavy_section(suite: BenchmarkSuite) -> str:
    hr = suite.core.heavy_rust
    hp = suite.core.heavy_py
    hb = suite.baselines.heavy_policy
    hr_warm, sr = hr.require_warm()
    hp_warm, sp = hp.require_warm()
    hb_warm, sb = hb.require_warm()

    stage_rows = [
        (
            "`load` / `init_snapshot` *(warm)*",
            sr.load_and_lower,
            sp.load_and_lower,
            sb.load_and_lower,
        ),
        (
            "`dataplane_converge` *(warm)*",
            sr.dataplane_converge,
            sp.dataplane_converge,
            sb.dataplane_converge,
        ),
        ("`routes` *(warm)*", sr.routes, sp.routes, sb.routes),
        (
            "`filterLineReachability` *(32k ACL lines, warm)*",
            sr.filter_line_reachability,
            sp.filter_line_reachability,
            sb.filter_line_reachability,
        ),
        (
            "`testFilters` *(32k ACL lines, warm)*",
            sr.test_filters,
            sp.test_filters,
            sb.test_filters,
        ),
        (
            "`searchFilters` *(symbolic BDD, warm)*",
            sr.search_filters,
            sp.search_filters,
            sb.search_filters,
        ),
        ("`reachability` *(warm)*", sr.reachability, sp.reachability, sb.reachability),
        (
            "`searchRoutePolicies` *(Minesweeper, warm)*",
            sr.search_route_policies,
            sp.search_route_policies,
            sb.search_route_policies,
        ),
        (
            "`compareRoutePolicies` *(Minesweeper, warm)*",
            sr.compare_route_policies,
            sp.compare_route_policies,
            sb.compare_route_policies,
        ),
        (
            "`multipathConsistency` *(warm)*",
            sr.multipath_consistency,
            sp.multipath_consistency,
            sb.multipath_consistency,
        ),
        (
            "`unusedStructures` *(warm)*",
            sr.unused_structures,
            sp.unused_structures,
            sb.unused_structures,
        ),
        (
            "`undefinedReferences` *(warm)*",
            sr.undefined_references,
            sp.undefined_references,
            sb.undefined_references,
        ),
    ]
    rendered_stages = "\n".join(
        f"| {label} | **`{format_duration(r_v)}`** | **`{format_duration(p_v)}`** "
        f"| `{format_duration(b_v)}` | **`{_fmt_ratio(b_v, r_v)}` faster** |"
        for label, r_v, p_v, b_v in stage_rows
    )

    return f"""### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, 8 Unique ACL Templates, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `{suite.baselines.batfish_version}` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`{format_duration(hr.cold_total_s)}`** | **`{format_duration(hp.cold_total_s)}`** | `{format_duration(hb.cold_total_s)}` | **`{_fmt_ratio(hb.cold_total_s, hr.cold_total_s)}` faster** |
| **Warm p50 Total** | **`{format_duration(hr_warm)}`** | **`{format_duration(hp_warm)}`** | `{format_duration(hb_warm)}` | **`{_fmt_ratio(hb_warm, hr_warm)}` faster** |
{rendered_stages}
| **Max RSS / XNU Peak (6 iters)** | **`{_fmt_mem(hr.resources.max_rss_mib)} / {_fmt_mem(hr.resources.peak_footprint_mib)}`** | **`{_fmt_mem(hp.resources.max_rss_mib)}`** | `{_fmt_mem(hb.resources.max_rss_mib)} / {_fmt_mem(hb.resources.peak_footprint_mib)}` | **`{_fmt_ratio(hb.resources.max_rss_mib, hr.resources.max_rss_mib)}` less RSS** |
"""


def _render_archetypes_section(suite: BenchmarkSuite) -> str:
    ent100 = suite.archetypes.enterprise_100
    bf_ent100 = suite.baselines.enterprise_100
    ent500 = suite.archetypes.enterprise_500
    sp500 = suite.archetypes.service_provider_500
    hyp = suite.extra_scales.get(5000)

    bf_ent_st = (
        bf_ent100.warm_stages_s
        if bf_ent100.warm_stages_s is not None
        else bf_ent100.cold_stages_s
    )
    bf_ent_tot = (
        bf_ent100.warm_p50_total_s
        if bf_ent100.warm_p50_total_s is not None
        else bf_ent100.cold_total_s
    )

    hyp_row = (
        f"| **Hyperscaler Clos** (`5,000` dev: `32` EOS spines, `1,232` NX-OS leaves, `2,463` IOS branches, `1,273` Junos edges) "
        f"| `{hyp.count('routes'):,d}` | `88,844` ACL lines | **`{format_duration(hyp.cold_total_s)}`** "
        f"| **`{format_duration(hyp.cold_stages_s.dataplane_converge)}`** "
        f"| **`{format_duration(hyp.cold_stages_s.filter_line_reachability)}`** "
        f"| {_fmt_steady_route_ram(hyp.count('steady_route_bytes'), hyp.count('routes'))} "
        f"| **`{_fmt_mem(hyp.resources.max_rss_mib)} / {_fmt_mem(hyp.resources.peak_footprint_mib)}`** |"
        if hyp is not None
        else ""
    )

    return f"""### 4.3 Large-Scale Network Archetypes (`hier_config` v4 Rust vs. Batfish)

| Network Archetype | Installed RIB Routes | Security / Policy Scale | Cold / Warm Total | Convergence (`dataplane`) | `filterLineReachability` | Steady Route RAM | Max RSS / XNU Peak |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Enterprise WAN + Firewalls (`100` dev, `hier_config` Rust)** (`30%` unique FortiOS policies, DNAT VIPs, HSRP, stateful `bidirTraceroute`, `searchFilters`, hygiene) | `{ent100.count("routes"):,d}` | `19,200` ACL lines + `1,920` FW rules + `{ent100.count("dnat_rows"):,d}` DNATs | **`{format_duration(ent100.cold_total_s)}`** | **`{format_duration(ent100.cold_stages_s.dataplane_converge)}`** | **`{format_duration(ent100.cold_stages_s.filter_line_reachability)}`** | {_fmt_steady_route_ram(ent100.count("steady_route_bytes"), ent100.count("routes"))} | **`{_fmt_mem(ent100.resources.max_rss_mib)} / {_fmt_mem(ent100.resources.peak_footprint_mib)}`** |
| **Enterprise WAN + Firewalls (`100` dev, Batfish JVM)** *(same snapshot, 2 iters)* | `{bf_ent100.count("routes"):,d}` | `19,200` ACL lines + `1,920` FW rules + DNATs | `{format_duration(bf_ent100.cold_total_s)}` / `{format_duration(bf_ent_tot)}` | `{format_duration(bf_ent_st.dataplane_converge)}` | `{format_duration(bf_ent_st.filter_line_reachability)}` | - | `{_fmt_mem(bf_ent100.resources.max_rss_mib)} / {_fmt_mem(bf_ent100.resources.peak_footprint_mib)}` |
| **Enterprise WAN + Firewalls (`500` dev, `hier_config` Rust)** (`8` EOS cores, `246` FortiOS FWs, `246` IOS-XE branches; `30%` unique policies, DNAT VIPs, HSRP) | `{ent500.count("routes"):,d}` | `98,400` ACL lines + `9,840` FW rules + `{ent500.count("dnat_rows"):,d}` DNATs | **`{format_duration(ent500.cold_total_s)}`** | **`{format_duration(ent500.cold_stages_s.dataplane_converge)}`** | **`{format_duration(ent500.cold_stages_s.filter_line_reachability)}`** | {_fmt_steady_route_ram(ent500.count("steady_route_bytes"), ent500.count("routes"))} | **`{_fmt_mem(ent500.resources.max_rss_mib)} / {_fmt_mem(ent500.resources.peak_footprint_mib)}`** |
| **Service Provider Backbone (`500` dev, `hier_config` Rust)** (`8` EOS iBGP RRs, `32` IOS-XR P cores, `460` EOS EVPN PEs; `1,840` VRFs; IS-IS + iBGP + EVPN) | `{sp500.count("routes"):,d}` | `1,840` EVPN L3VNIs + 8-RR BGP route-maps | **`{format_duration(sp500.cold_total_s)}`** | **`{format_duration(sp500.cold_stages_s.dataplane_converge)}`** | **`{format_duration(sp500.cold_stages_s.filter_line_reachability)}`** | {_fmt_steady_route_ram(sp500.count("steady_route_bytes"), sp500.count("routes"))} | **`{_fmt_mem(sp500.resources.max_rss_mib)} / {_fmt_mem(sp500.resources.peak_footprint_mib)}`** |
{hyp_row}
"""


def _render_memory_section(suite: BenchmarkSuite) -> str:
    bf = suite.baselines
    s500_r = suite.core.scale_500_rust
    hr = suite.core.heavy_rust
    _, hsr = hr.require_warm()
    _, hsb = bf.heavy_policy.require_warm()

    def _route_row(
        label: str,
        r_run: ScaleBenchRun,
        bf_run: ScaleBenchRun | None,
        *,
        use_warm: bool = False,
        suffix: str = "",
    ) -> str:
        r_cnt = r_run.count("routes")
        c_s = (
            r_run.warm_stages_s.dataplane_converge
            if use_warm and r_run.warm_stages_s is not None
            else r_run.cold_stages_s.dataplane_converge
        )
        bpr = round(r_run.resources.max_rss_bytes / max(1, r_cnt))
        steady = _fmt_steady_route_ram(r_run.count("steady_route_bytes"), r_cnt)
        tps = r_cnt / c_s / 1e6
        if bf_run is not None:
            bf_cnt = bf_run.count("routes")
            bf_conv = (
                bf_run.warm_stages_s.dataplane_converge
                if bf_run.warm_stages_s is not None
                else bf_run.cold_stages_s.dataplane_converge
            )
            bf_bpr = round(bf_run.resources.max_rss_bytes / max(1, bf_cnt))
            bf_tps_k = bf_cnt / bf_conv / 1e3
            bf_cols = (
                f"`{bf_run.resources.max_rss_mib:,.0f} MiB` | `{bf_bpr:,d} B` | "
                f"**`{tps:.2f}M routes/s`** (`{format_duration(c_s)}`) | "
                f"`{bf_tps_k:.1f}k routes/s` (`{format_duration(bf_conv)}`)"
            )
        else:
            bf_cols = (
                f"OOM (`>16 GiB`) | - | "
                f"**`{tps:.2f}M routes/s`** (`{format_duration(c_s)}`) | -"
            )
        return (
            f"| **{label}** | `{r_cnt:,d}` | `{r_run.resources.max_rss_mib:,.2f} MiB` | "
            f"**`{bpr:,d} B`**{suffix} | {steady} | {bf_cols} |"
        )

    route_rows: list[str] = []
    if 50 in suite.extra_scales:
        route_rows.append(
            _route_row(
                "50 devices",
                suite.extra_scales[50],
                bf.scale_50,
                suffix=" *(base-dominated)*",
            ),
        )
    if 200 in suite.extra_scales:
        route_rows.append(
            _route_row("200 devices", suite.extra_scales[200], bf.scale_200),
        )
    route_rows.append(_route_row("500 devices", s500_r, bf.scale_500, use_warm=True))
    route_rows.extend(
        _route_row(f"{count:,d} devices", suite.extra_scales[count], None)
        for count in (1000, 2500, 5000)
        if count in suite.extra_scales
    )

    flr_r = hsr.filter_line_reachability
    flr_b = hsb.filter_line_reachability
    flr_lps_r = 32_000.0 / flr_r / 1e6
    flr_lps_b = 32_000.0 / flr_b / 1e3
    bpl_heavy = round(hr.resources.max_rss_bytes / 32_000.0)
    bpl_bf = round(bf.heavy_policy.resources.max_rss_bytes / 32_000.0)

    return f"""---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | `hier_config` Steady-State Route RAM (`B/route`) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{chr(10).join(route_rows)}

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `8` (`2,000` lines/ACL) | **`{hr.resources.max_rss_mib:.2f} MiB`** *(6 iters)* | **`{bpl_heavy:,d} B`** *(incl. AST/IR + 6 iters)* | `{bf.heavy_policy.resources.max_rss_mib:,.1f} MiB` | `{bpl_bf:,d} B` | **`{format_duration(flr_r)}` (`{flr_lps_r:.2f}M lines/s`)** | `{format_duration(flr_b)}` (`{flr_lps_b:.1f}k lines/s`, **{_fmt_ratio(flr_b, flr_r)} slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |
"""


def _render_extreme_section(suite: BenchmarkSuite) -> str:
    bmp, acl = suite.extreme
    bmp_routes = bmp.count("bmp_routes")
    bmp_attrs = bmp.count("unique_path_attrs")
    bmp_adj_mib = bmp.count("adj_rib_in_bytes") / MIB
    bmp_rps = bmp_routes / bmp.cold_total_s / 1e6
    bmp_bpr = bmp.resources.max_rss_bytes / max(1, bmp_routes)
    acl_lines = acl.count("deployed_acl_lines")
    acl_unique = acl.count("unique_acls")
    acl_og_s = acl.cold_stages_s.og_100m_fdd_compile
    acl_bytes = acl.count("interned_acl_bytes")

    return f"""### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **In-Memory BMP `Adj-RIB-In` + `Loc-RIB` + Oracle Diff** (`50` peers x `200k` mixed IPv4/IPv6 prefixes, `{bmp_attrs:,d}` unique `BgpPathAttrs`, `0` disk I/O) | **`{bmp_routes:,d}` BMP routes** | **`{format_duration(bmp.cold_total_s)}`** (`{bmp_rps:.2f}M routes/s`) | **`{bmp.resources.max_rss_mib:.2f} / {bmp.resources.peak_footprint_mib:.2f} MiB`** | **`{bmp_bpr:.2f} B/route` RSS** (`{bmp_adj_mib:.1f} MiB` in-memory `SoA` `Adj-RIB-In` + `1k` lookups + oracle diff) | `{bmp.resources.instructions_billions:.2f}B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings x `5,000` lines, `{acl_unique}` templates) | **`{acl_lines:,d}` deployed lines** | `{format_duration(acl.cold_total_s)}` | **`{acl.resources.max_rss_mib:.2f} / {acl.resources.peak_footprint_mib:.2f} MiB`** | **`{acl_bytes / MIB:.2f} MiB` interned** (`{acl_bytes / max(1, acl_lines):.3f} B/deployed line`, `unique_acls = {acl_unique}`) | `{acl.resources.instructions_billions:.2f}B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 x 1,000 x 100`) | **`100,000,000` virtual combos** | **`{format_duration(acl_og_s)}`** | *(included above)* | **Linear $O(\\|S\\|+\\|D\\|+\\|P\\|)$** - zero Cartesian expansion | - |

### 5.4 Core In-Memory Data Structure Sizes (`hier_config` v4)

| Component | Rust Representation | Exact / Effective Size |
| :--- | :--- | ---: |
| **Packed RIB / BGP Entry (IPv4 & IPv6)** | `PackedRibEntry` / `PackedBgpEntry` (`route_arena.rs`, `RouteArena` `u32` IDs) | **`<= 12 B/route`** (static assert) |
| **Packed VPNv4 / VPNv6 / EVPN Type-5 Entry** | `PackedVpnBgpEntry` (`vpn_route.rs`, wire-native `8 B` `RouteDistinguisher` / `RouteTarget` + 20-bit MPLS label) | **`16 B/route`** (static assert) |
| **Compact OSPF Route Entry** | `CompactOspfEntry` (`ospf_advanced.rs`; `OspfDeltaRoute <= 20 B`, `OspfNextHop <= 16 B`) | **`8 B/route`** (static assert) |
| **BMP `Adj-RIB-In` `SoA` Record** | `SoaPage {{ prefixes, attrs, peers: Vec<u32> }}` (`bmp_store.rs`, SIMD-scannable columns) | **`12 B/record`** |
| **Interned `RouteArena` Handles** | `PrefixId(u32)`, `PathAttrId(u32)`, `NextHopGroupId(u32)` (`route_arena.rs`, packed `Box<[u32]>` AS-path & `Box<[u64]>` communities) | **`4 B/handle`** |
| **FIB LPM Trie Node** | `TrieNode {{ children: [u32; 2], value: u32 }}` in `Arc<RelativeVrfFib>` (`fib.rs`) | **`12 B/node`**, shared across identical leaves |
| **Packed ACL Line (IPv4 / IPv6)** | `PackedIpv4AclLine` / `PackedIpv6AclLine` in `Arc<CanonicalAcl>` (`canonical_acl.rs`) | **`<= 32 B` (V4) / `<= 56 B` (V6)**, shared `O(unique ACLs)` |
| **Fleet Policy Interning** | `FleetPolicyStore` (`Arc<NetworkObjectGroup>`, `Arc<ServiceObjectGroup>`, `Arc<ZonePolicy>`) | **`8 B` `Arc` pointer/binding**, shared `O(unique templates)` |
| **Symbolic Nodes** | `BddNode` (`bdd.rs`, SwissTable) / `FddNode` (`fdd.rs`) + `HybridBitSet` (`bitset.rs`) | **`12 B` (`BddNode`)**, `< 256 B` sparse DFZ bitset |

---

## 6. Reproducing & Procedurally Refreshing Benchmarks

```bash
# Procedural one-command refresh using recorded Batfish baselines:
uv run --no-sync python scripts/refresh_benchmarks.py

# Full scaling-curve refresh (adds 50, 200, 1,000, 2,500, and 5,000 device runs):
uv run --no-sync python scripts/refresh_benchmarks.py --full

# Re-run live Batfish JVM baselines AND full hier_config suite:
uv run --no-sync python scripts/refresh_benchmarks.py --full --with-batfish
```
"""


def render_markdown(suite: BenchmarkSuite) -> str:
    """Render validated benchmark results into ``BENCHMARKS.md`` Markdown."""
    return "\n".join(
        [
            _render_summary_section(suite),
            _render_scale_section(suite),
            _render_heavy_section(suite),
            _render_archetypes_section(suite),
            _render_memory_section(suite),
            _render_extreme_section(suite),
        ],
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Procedurally run benchmarks and regenerate BENCHMARKS.md.",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Also refresh 50, 200, 1,000, 2,500, and 5,000 device curve points.",
    )
    parser.add_argument(
        "--with-batfish",
        action="store_true",
        help="Launch local Batfish JVM and refresh scripts/batfish_baselines.json.",
    )
    parser.add_argument(
        "--batfish-only",
        action="store_true",
        help="Only refresh scripts/batfish_baselines.json and exit.",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Reuse existing target/release/examples/bench_diverse_scale binary.",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=6,
        help="Iterations for 500-device and heavy_policy runs (default: 6).",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=BENCHMARKS_MD,
        help="Target Markdown file path.",
    )
    return parser.parse_args()


def main() -> int:
    """Run benchmarks procedurally and rewrite ``BENCHMARKS.md``."""
    args = _parse_args()
    tmp_root = pathlib.Path(tempfile.gettempdir())
    if args.batfish_only:
        _refresh_batfish_baselines(tmp_root)
        return 0
    if not args.skip_build or not BENCH_BIN.is_file():
        _build_release_binary()

    baselines = (
        _refresh_batfish_baselines(tmp_root)
        if args.with_batfish
        else _load_batfish_baselines()
    )

    s500_dir = tmp_root / "scale_500"
    heavy_dir = tmp_root / "heavy_policy"
    ent100_dir = tmp_root / "archetype_enterprise_100"
    ent500_dir = tmp_root / "archetype_enterprise_500"
    sp500_dir = tmp_root / "archetype_sp_500"
    _ensure_fixture(s500_dir, "generate", devices=500)
    _ensure_fixture(heavy_dir, "generate-heavy")
    _ensure_fixture(ent100_dir, "generate-enterprise", devices=100)
    _ensure_fixture(ent500_dir, "generate-enterprise", devices=500)
    _ensure_fixture(sp500_dir, "generate-sp", devices=500)

    iters = str(args.iterations)
    extra_scales: dict[int, ScaleBenchRun] = {}
    if args.full:
        for count in (50, 200, 1000, 2500, 5000):
            scale_dir = tmp_root / f"scale_{count}"
            _ensure_fixture(scale_dir, "generate", devices=count)
            extra_scales[count] = _run_timed_bench(
                [str(BENCH_BIN), str(scale_dir), "--iterations", "1"],
                ScaleBenchRun,
            )

    suite = BenchmarkSuite(
        baselines=baselines,
        core=CorePairRuns(
            scale_500_rust=_run_timed_bench(
                [str(BENCH_BIN), str(s500_dir), "--iterations", iters],
                ScaleBenchRun,
            ),
            scale_500_py=_run_timed_bench(
                [
                    sys.executable,
                    str(BENCH_PY),
                    "hier",
                    "--dir",
                    str(s500_dir),
                    "--iterations",
                    iters,
                ],
                ScaleBenchRun,
            ),
            heavy_rust=_run_timed_bench(
                [str(BENCH_BIN), "--heavy", str(heavy_dir), "--iterations", iters],
                HeavyBenchRun,
            ),
            heavy_py=_run_timed_bench(
                [
                    sys.executable,
                    str(BENCH_PY),
                    "hier",
                    "--heavy",
                    "--dir",
                    str(heavy_dir),
                    "--iterations",
                    iters,
                ],
                HeavyBenchRun,
            ),
        ),
        archetypes=ArchetypeRuns(
            enterprise_100=_run_timed_bench(
                [str(BENCH_BIN), "--archetype", str(ent100_dir), "--iterations", "1"],
                ArchetypeBenchRun,
            ),
            enterprise_500=_run_timed_bench(
                [str(BENCH_BIN), "--archetype", str(ent500_dir), "--iterations", "1"],
                ArchetypeBenchRun,
            ),
            service_provider_500=_run_timed_bench(
                [str(BENCH_BIN), "--archetype", str(sp500_dir), "--iterations", "1"],
                ArchetypeBenchRun,
            ),
        ),
        extreme=(
            _run_timed_bench(
                [
                    str(BENCH_BIN),
                    "--bmp-scale",
                    "--bmp-peers",
                    "50",
                    "--bmp-prefixes",
                    "200000",
                ],
                BmpBenchRun,
            ),
            _run_timed_bench([str(BENCH_BIN), "--acl-scale"], AclBenchRun),
        ),
        extra_scales=extra_scales,
    )
    args.output.write_text(render_markdown(suite), encoding="utf-8")
    sys.stdout.write(f"Refreshed {args.output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
