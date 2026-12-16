"""Batfish JVM lifecycle helper and ``pybatfish`` workload runners."""

from __future__ import annotations

import contextlib
import importlib
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import tempfile
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass(frozen=True)
class _BatfishCtx:
    bf: object
    header_cls: object
    bgp_cls: object
    snap_name: str
    t0: float
    stages: dict[str, float]
    counts: dict[str, object]


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BATFISH_CACHE_DIR = REPO_ROOT / ".cache" / "batfish-jvm"

_MAX_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE)
_PEAK_FOOTPRINT_RE = re.compile(
    r"^\s*(\d+)\s+peak memory footprint\s*$",
    re.MULTILINE,
)
_INSTRUCTIONS_RE = re.compile(r"^\s*(\d+)\s+instructions retired\s*$", re.MULTILINE)


def _time_stage(fn: Callable[[], int]) -> tuple[float, int]:
    start = time.perf_counter()
    count = fn()
    return round(time.perf_counter() - start, 6), count


def _run_batfish_heavy(
    ctx: _BatfishCtx,
) -> tuple[float, dict[str, float], dict[str, object]]:
    bf, header_constraints_cls, bgp_constraints_cls = (
        ctx.bf,
        ctx.header_cls,
        ctx.bgp_cls,
    )
    snap_name, t0, stages, counts = ctx.snap_name, ctx.t0, ctx.stages, ctx.counts
    t_dp0 = time.perf_counter()
    bf.generate_dataplane()  # type: ignore[attr-defined]
    stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 6)
    stages["routes"], counts["routes"] = _time_stage(
        lambda: len(bf.q.routes().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(bf.q.filterLineReachability().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.testFilters(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps="10.1.1.10",
                    dstIps="172.30.16.10",
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["searchFilters"], counts["search_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.searchFilters(  # type: ignore[attr-defined]
                action="permit",
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps="10.1.0.0/16",
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability"], counts["reachability_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": "heavy-edge-01"},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps="10.1.0.0/16",
                    dstIps="172.30.16.0/24",
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.searchRoutePolicies(  # type: ignore[attr-defined]
                nodes="heavy-spine-01",
                policies="RM_ENT_POLICY",
                action="permit",
                inputConstraints=bgp_constraints_cls(prefix=["10.2.0.0/16"]),  # type: ignore[operator]
            )
            .answer()
            .frame(),
        ),
    )
    stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.compareRoutePolicies(  # type: ignore[attr-defined]
                nodes="heavy-spine-01",
                policy="RM_ENT_POLICY",
                referencePolicy="RM_ENT_POLICY_ALT",
            )
            .answer(snapshot=snap_name, reference_snapshot=snap_name)
            .frame(),
        ),
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(bf.q.multipathConsistency().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["unusedStructures"], counts["unused_structures_rows"] = _time_stage(
        lambda: len(bf.q.unusedStructures().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["undefinedReferences"], counts["undefined_references_rows"] = _time_stage(
        lambda: len(bf.q.undefinedReferences().answer().frame()),  # type: ignore[attr-defined]
    )
    return round(time.perf_counter() - t0, 6), stages, counts


def _run_batfish_enterprise(
    ctx: _BatfishCtx,
    meta: dict[str, str],
) -> tuple[float, dict[str, float], dict[str, object]]:
    bf, header_constraints_cls = ctx.bf, ctx.header_cls
    t0, stages, counts = ctx.t0, ctx.stages, ctx.counts
    t_dp0 = time.perf_counter()
    bf.generate_dataplane()  # type: ignore[attr-defined]
    stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 6)
    stages["routes"], counts["routes"] = _time_stage(
        lambda: len(bf.q.routes().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["bgpSessionCompatibility"], counts["bgp_compat"] = _time_stage(
        lambda: len(bf.q.bgpSessionCompatibility().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(bf.q.filterLineReachability().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.testFilters(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["searchFilters"], counts["search_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.searchFilters(  # type: ignore[attr-defined]
                action="permit",
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["unusedStructures"], counts["unused_structures_rows"] = _time_stage(
        lambda: len(bf.q.unusedStructures().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["undefinedReferences"], counts["undefined_references_rows"] = _time_stage(
        lambda: len(bf.q.undefinedReferences().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["reachability"], counts["reachability_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": meta["start_edge"]},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_prefix"],
                    dstIps=meta["target_dst_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(
            bf.q.bidirectionalTraceroute(  # type: ignore[attr-defined]
                startLocation=meta["start_edge"],
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(bf.q.multipathConsistency().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["detectLoops"], counts["loops"] = _time_stage(
        lambda: len(bf.q.detectLoops().answer().frame()),  # type: ignore[attr-defined]
    )
    return round(time.perf_counter() - t0, 6), stages, counts


def _run_batfish_scale(
    ctx: _BatfishCtx,
    meta: dict[str, str],
) -> tuple[float, dict[str, float], dict[str, object]]:
    bf, header_constraints_cls, bgp_constraints_cls = (
        ctx.bf,
        ctx.header_cls,
        ctx.bgp_cls,
    )
    snap_name, t0, stages, counts = ctx.snap_name, ctx.t0, ctx.stages, ctx.counts
    stages["layer3Edges"], counts["l3_edges"] = _time_stage(
        lambda: len(bf.q.layer3Edges().answer().frame()),  # type: ignore[attr-defined]
    )
    t_dp0 = time.perf_counter()
    bf.generate_dataplane()  # type: ignore[attr-defined]
    stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 6)
    stages["routes_spine01"], counts["routes_spine01"] = _time_stage(
        lambda: len(bf.q.routes(nodes="spine-01").answer().frame()),  # type: ignore[attr-defined]
    )
    stages["routes_all"], counts["routes"] = _time_stage(
        lambda: len(bf.q.routes().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["bgpSessionCompatibility"], counts["bgp_compat"] = _time_stage(
        lambda: len(bf.q.bgpSessionCompatibility().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["ospfSessionCompatibility"], counts["ospf_compat"] = _time_stage(
        lambda: len(bf.q.ospfSessionCompatibility().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["filterLineReachability"], counts["shadowed_acl_lines"] = _time_stage(
        lambda: len(bf.q.filterLineReachability().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["testFilters"], counts["test_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.testFilters(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["searchFilters"], counts["search_filters_rows"] = _time_stage(
        lambda: len(
            bf.q.searchFilters(  # type: ignore[attr-defined]
                action="permit",
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["unusedStructures"], counts["unused_structures_rows"] = _time_stage(
        lambda: len(bf.q.unusedStructures().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["undefinedReferences"], counts["undefined_references_rows"] = _time_stage(
        lambda: len(bf.q.undefinedReferences().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["traceroute"], counts["traceroute_rows"] = _time_stage(
        lambda: len(
            bf.q.traceroute(  # type: ignore[attr-defined]
                startLocation=meta["start_edge"],
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["bidirectionalTraceroute"], counts["bidir_traceroute_rows"] = _time_stage(
        lambda: len(
            bf.q.bidirectionalTraceroute(  # type: ignore[attr-defined]
                startLocation=meta["start_edge"],
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    dstIps=meta["target_dst_ip"],
                    ipProtocols=["TCP"],
                    srcPorts="50000",
                    dstPorts="443",
                ),
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_single_src"], counts["reachability_single_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": meta["start_edge"]},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_prefix"],
                    dstIps=meta["target_dst_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_all_sources"], counts["reachability_all_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps="10.0.0.0/8",
                    dstIps=meta["target_dst_prefix"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["reachability_any_dst"], counts["reachability_any_dst_rows"] = _time_stage(
        lambda: len(
            bf.q.reachability(  # type: ignore[attr-defined]
                pathConstraints={"startLocation": meta["start_edge"]},
                headers=header_constraints_cls(  # type: ignore[operator]
                    srcIps=meta["start_src_ip"],
                    ipProtocols=["TCP"],
                    dstPorts="443",
                ),
                actions="SUCCESS",
            )
            .answer()
            .frame(),
        ),
    )
    stages["multipathConsistency"], counts["multipath_rows"] = _time_stage(
        lambda: len(bf.q.multipathConsistency().answer().frame()),  # type: ignore[attr-defined]
    )
    stages["searchRoutePolicies"], counts["search_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.searchRoutePolicies(  # type: ignore[attr-defined]
                nodes="spine-01",
                policies="RM_TO_LEAF",
                action="permit",
                inputConstraints=bgp_constraints_cls(prefix=["10.1.0.0/16"]),  # type: ignore[operator]
            )
            .answer()
            .frame(),
        ),
    )
    stages["compareRoutePolicies"], counts["compare_rp_rows"] = _time_stage(
        lambda: len(
            bf.q.compareRoutePolicies(  # type: ignore[attr-defined]
                nodes="spine-01",
                policy="RM_TO_LEAF",
                referencePolicy="RM_TO_LEAF_ALT",
            )
            .answer(snapshot=snap_name, reference_snapshot=snap_name)
            .frame(),
        ),
    )
    stages["detectLoops"], counts["loops"] = _time_stage(
        lambda: len(bf.q.detectLoops().answer().frame()),  # type: ignore[attr-defined]
    )
    delta_dir = pathlib.Path(meta["delta_dir"])
    if delta_dir.exists():
        fork_name = f"{snap_name}_fork"
        stages["differentialReachability_fork"], counts["diff_reachability_rows"] = (
            _time_stage(
                lambda: (
                    bf.fork_snapshot(  # type: ignore[attr-defined]
                        base_name=snap_name,
                        name=fork_name,
                        add_files=str(delta_dir),
                        overwrite=True,
                    ),
                    len(
                        bf.q.differentialReachability(  # type: ignore[attr-defined]
                            pathConstraints={"startLocation": meta["start_edge"]},
                            headers=header_constraints_cls(  # type: ignore[operator]
                                srcIps=meta["start_src_prefix"],
                                dstIps=meta["target_dst_prefix"],
                                ipProtocols=["TCP"],
                                dstPorts="443",
                            ),
                        )
                        .answer(snapshot=fork_name, reference_snapshot=snap_name)
                        .frame(),
                    ),
                )[1],
            )
        )
        stages["compareFilters_fork"], counts["compare_filters_rows"] = _time_stage(
            lambda: len(
                bf.q.compareFilters()  # type: ignore[attr-defined]
                .answer(snapshot=fork_name, reference_snapshot=snap_name)
                .frame(),
            ),
        )
    return round(time.perf_counter() - t0, 6), stages, counts


def run_batfish_workload(
    snapshot_dir: pathlib.Path,
    meta: dict[str, str],
    *,
    host: str = "localhost",
    iterations: int = 1,
    mode: str = "scale",
) -> list[tuple[float, dict[str, float], dict[str, object]]]:
    """Execute ``iterations`` passes on a live Batfish JVM via ``pybatfish``."""
    session_mod = importlib.import_module("pybatfish.client.session")
    datamodel_mod = importlib.import_module("pybatfish.datamodel")
    route_mod = importlib.import_module("pybatfish.datamodel.route")

    bf = session_mod.Session(host=host)
    bf.set_network(f"bench-{snapshot_dir.name}")
    runs: list[tuple[float, dict[str, float], dict[str, object]]] = []
    for idx in range(iterations):
        snap_name = f"snap_{idx}"
        t0 = time.perf_counter()
        bf.init_snapshot(str(snapshot_dir), name=snap_name, overwrite=True)
        ctx = _BatfishCtx(
            bf=bf,
            header_cls=datamodel_mod.HeaderConstraints,
            bgp_cls=route_mod.BgpRouteConstraints,
            snap_name=snap_name,
            t0=t0,
            stages={"load_and_lower": round(time.perf_counter() - t0, 6)},
            counts={},
        )
        if mode == "heavy":
            runs.append(_run_batfish_heavy(ctx))
        elif mode == "enterprise":
            runs.append(_run_batfish_enterprise(ctx, meta))
        else:
            runs.append(_run_batfish_scale(ctx, meta))
    return runs


def _find_batfish_binaries() -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    jar = BATFISH_CACHE_DIR / "assets" / "allinone-bundle.jar"
    py = BATFISH_CACHE_DIR / "venv" / "bin" / "python"
    java_matches = sorted((BATFISH_CACHE_DIR / "jvm").glob("**/bin/java"))
    if not jar.is_file() or not py.is_file() or not java_matches:
        msg = f"Cached Batfish JVM environment not found under {BATFISH_CACHE_DIR}"
        raise FileNotFoundError(msg)
    return java_matches[0], jar, py


def _wait_for_port(host: str, port: int, timeout_s: float = 60.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        with (
            contextlib.suppress(OSError),
            socket.create_connection(
                (host, port),
                timeout=1.0,
            ),
        ):
            return
        time.sleep(0.5)
    msg = f"Timed out waiting for Batfish JVM on {host}:{port}"
    raise TimeoutError(msg)


def _run_batfish_client(client_cmd: list[str]) -> str:
    _wait_for_port("127.0.0.1", 9996, timeout_s=60.0)
    proc = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        client_cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        msg = (
            f"Batfish client failed ({proc.returncode}): {' '.join(client_cmd)}\n"
            f"stderr:\n{proc.stderr[-800:]}"
        )
        raise RuntimeError(msg)
    return proc.stdout


def _stop_jvm(jvm_proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(jvm_proc.pid, signal.SIGINT)
    try:
        jvm_proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(jvm_proc.pid, signal.SIGKILL)
        jvm_proc.wait(timeout=10)


def _extract_int(pattern: re.Pattern[str], text: str) -> int:
    match = pattern.search(text)
    return int(match.group(1)) if match else 0


def run_batfish_isolated_raw(
    bench_py: pathlib.Path,
    fixture_dir: pathlib.Path,
    *,
    iterations: int,
    extra_args: list[str],
    xmx: str = "16g",
) -> tuple[str, tuple[int, int, int]]:
    """Launch a fresh Batfish JVM under ``/usr/bin/time -l`` and return stdout + stats."""
    java_bin, jar_path, bf_py = _find_batfish_binaries()
    assets_dir = BATFISH_CACHE_DIR / "assets"
    storage_dir = pathlib.Path(tempfile.mkdtemp(prefix="bf_storage_"))
    jvm_stderr_path = storage_dir / "jvm_time.log"
    jvm_cmd = [
        "/usr/bin/time",
        "-l",
        str(java_bin),
        f"-Xmx{xmx}",
        f"-Dlog4j.configurationFile={assets_dir / 'log4j2.yaml'}",
        "-cp",
        str(jar_path),
        "org.batfish.allinone.Main",
        "-runclient",
        "false",
        "-loglevel",
        "warn",
        "-coordinatorargs",
        f"-templatedirs {assets_dir / 'questions'} -containerslocation {storage_dir}",
    ]
    client_cmd = [
        str(bf_py),
        str(bench_py),
        "batfish",
        "--dir",
        str(fixture_dir),
        "--iterations",
        str(iterations),
        "--host",
        "127.0.0.1",
        *extra_args,
    ]
    with (
        jvm_stderr_path.open("w", encoding="utf-8") as err_file,
        subprocess.Popen(  # ruff:ignore[subprocess-without-shell-equals-true]
            jvm_cmd,
            cwd=REPO_ROOT,
            stdout=subprocess.DEVNULL,
            stderr=err_file,
            start_new_session=True,
        ) as jvm_proc,
    ):
        try:
            stdout = _run_batfish_client(client_cmd)
        finally:
            _stop_jvm(jvm_proc)
    jvm_stderr = jvm_stderr_path.read_text(encoding="utf-8", errors="replace")
    shutil.rmtree(storage_dir, ignore_errors=True)
    return stdout, (
        _extract_int(_MAX_RSS_RE, jvm_stderr),
        _extract_int(_PEAK_FOOTPRINT_RE, jvm_stderr),
        _extract_int(_INSTRUCTIONS_RE, jvm_stderr),
    )
