"""Batfish JVM lifecycle helper and ``pybatfish`` workload runners."""

from __future__ import annotations

import contextlib
import importlib
import os
import pathlib
import shutil
import signal
import socket
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import tempfile
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from scripts._common import parse_time_l_metrics

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping


@dataclass(frozen=True)
class _BatfishCtx:
    bf: object
    header_cls: object
    bgp_cls: object
    snap_name: str
    t0: float
    stages: dict[str, float]
    counts: dict[str, object]

    def record(self, stage: str, count_key: str, fn: Callable[[], int]) -> None:
        self.stages[stage], self.counts[count_key] = _time_stage(fn)

    def record_q(
        self,
        stage: str,
        count_key: str,
        q_name: str,
        *,
        answer_kwargs: Mapping[str, object] | None = None,
        **q_kwargs: object,
    ) -> None:
        def _run() -> int:
            query = getattr(self.bf.q, q_name)(**q_kwargs)  # type: ignore[attr-defined]  # pylint: disable=no-member
            ans = query.answer(**(answer_kwargs or {}))
            return len(ans.frame())

        self.record(stage, count_key, _run)

    def tcp_headers(
        self,
        *,
        src: str,
        dst: str | None = None,
        src_port: str | None = None,
    ) -> object:
        kwargs: dict[str, object] = {
            "srcIps": src,
            "ipProtocols": ["TCP"],
            "dstPorts": "443",
        }
        if dst is not None:
            kwargs["dstIps"] = dst
        if src_port is not None:
            kwargs["srcPorts"] = src_port
        return self.header_cls(**kwargs)  # type: ignore[operator]  # pylint: disable=not-callable

    def converge(self) -> None:
        t_dp0 = time.perf_counter()
        self.bf.generate_dataplane()  # type: ignore[attr-defined]  # pylint: disable=no-member
        self.stages["dataplane_converge"] = round(time.perf_counter() - t_dp0, 6)

    def record_filter_and_structure_stages(
        self,
        *,
        src_ip: str,
        dst_ip: str,
        src_prefix: str,
    ) -> None:
        self.record_q(
            "filterLineReachability",
            "shadowed_acl_lines",
            "filterLineReachability",
        )
        self.record_q(
            "testFilters",
            "test_filters_rows",
            "testFilters",
            headers=self.tcp_headers(src=src_ip, dst=dst_ip, src_port="50000"),
        )
        self.record_q(
            "searchFilters",
            "search_filters_rows",
            "searchFilters",
            action="permit",
            headers=self.tcp_headers(src=src_prefix),
        )
        self.record_q("unusedStructures", "unused_structures_rows", "unusedStructures")
        self.record_q(
            "undefinedReferences",
            "undefined_references_rows",
            "undefinedReferences",
        )

    def record_route_policy_stages(
        self,
        *,
        nodes: str,
        policy: str,
        alt_policy: str,
        prefix: str,
    ) -> None:
        self.record_q(
            "searchRoutePolicies",
            "search_rp_rows",
            "searchRoutePolicies",
            nodes=nodes,
            policies=policy,
            action="permit",
            inputConstraints=self.bgp_cls(prefix=[prefix]),  # type: ignore[operator]  # pylint: disable=not-callable
        )
        self.record_q(
            "compareRoutePolicies",
            "compare_rp_rows",
            "compareRoutePolicies",
            nodes=nodes,
            policy=policy,
            referencePolicy=alt_policy,
            answer_kwargs={
                "snapshot": self.snap_name,
                "reference_snapshot": self.snap_name,
            },
        )

    def finish(self) -> tuple[float, dict[str, float], dict[str, object]]:
        return round(time.perf_counter() - self.t0, 6), self.stages, self.counts


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
BATFISH_CACHE_DIR = REPO_ROOT / ".cache" / "batfish-jvm"


def _time_stage(fn: Callable[[], int]) -> tuple[float, int]:
    start = time.perf_counter()
    count = fn()
    return round(time.perf_counter() - start, 6), count


def _run_batfish_heavy(
    ctx: _BatfishCtx,
) -> tuple[float, dict[str, float], dict[str, object]]:
    ctx.converge()
    ctx.record_q("routes", "routes", "routes")
    ctx.record_filter_and_structure_stages(
        src_ip="10.1.1.10",
        dst_ip="172.30.16.10",
        src_prefix="10.1.0.0/16",
    )
    ctx.record_q(
        "reachability",
        "reachability_rows",
        "reachability",
        pathConstraints={"startLocation": "heavy-edge-01"},
        headers=ctx.tcp_headers(src="10.1.0.0/16", dst="172.30.16.0/24"),
        actions="SUCCESS",
    )
    ctx.record_route_policy_stages(
        nodes="heavy-spine-01",
        policy="RM_ENT_POLICY",
        alt_policy="RM_ENT_POLICY_ALT",
        prefix="10.2.0.0/16",
    )
    ctx.record_q("multipathConsistency", "multipath_rows", "multipathConsistency")
    return ctx.finish()


def _run_batfish_enterprise(
    ctx: _BatfishCtx,
    meta: dict[str, str],
) -> tuple[float, dict[str, float], dict[str, object]]:
    ctx.converge()
    ctx.record_q("routes", "routes", "routes")
    ctx.record_q("bgpSessionCompatibility", "bgp_compat", "bgpSessionCompatibility")
    ctx.record_filter_and_structure_stages(
        src_ip=meta["start_src_ip"],
        dst_ip=meta["target_dst_ip"],
        src_prefix=meta["start_src_prefix"],
    )
    ctx.record_q(
        "reachability",
        "reachability_rows",
        "reachability",
        pathConstraints={"startLocation": meta["start_edge"]},
        headers=ctx.tcp_headers(
            src=meta["start_src_prefix"],
            dst=meta["target_dst_prefix"],
        ),
        actions="SUCCESS",
    )
    ctx.record_q(
        "bidirectionalTraceroute",
        "bidir_traceroute_rows",
        "bidirectionalTraceroute",
        startLocation=meta["start_edge"],
        headers=ctx.tcp_headers(
            src=meta["start_src_ip"],
            dst=meta["target_dst_ip"],
            src_port="50000",
        ),
    )
    ctx.record_q("multipathConsistency", "multipath_rows", "multipathConsistency")
    ctx.record_q("detectLoops", "loops", "detectLoops")
    return ctx.finish()


def _run_batfish_scale(
    ctx: _BatfishCtx,
    meta: dict[str, str],
) -> tuple[float, dict[str, float], dict[str, object]]:
    ctx.record_q("layer3Edges", "l3_edges", "layer3Edges")
    ctx.converge()
    ctx.record_q("routes_spine01", "routes_spine01", "routes", nodes="spine-01")
    ctx.record_q("routes_all", "routes", "routes")
    ctx.record_q("bgpSessionCompatibility", "bgp_compat", "bgpSessionCompatibility")
    ctx.record_q("ospfSessionCompatibility", "ospf_compat", "ospfSessionCompatibility")
    ctx.record_filter_and_structure_stages(
        src_ip=meta["start_src_ip"],
        dst_ip=meta["target_dst_ip"],
        src_prefix=meta["start_src_prefix"],
    )
    flow_hdrs = ctx.tcp_headers(
        src=meta["start_src_ip"],
        dst=meta["target_dst_ip"],
        src_port="50000",
    )
    ctx.record_q(
        "traceroute",
        "traceroute_rows",
        "traceroute",
        startLocation=meta["start_edge"],
        headers=flow_hdrs,
    )
    ctx.record_q(
        "bidirectionalTraceroute",
        "bidir_traceroute_rows",
        "bidirectionalTraceroute",
        startLocation=meta["start_edge"],
        headers=flow_hdrs,
    )
    single_hdrs = ctx.tcp_headers(
        src=meta["start_src_prefix"],
        dst=meta["target_dst_prefix"],
    )
    ctx.record_q(
        "reachability_single_src",
        "reachability_single_rows",
        "reachability",
        pathConstraints={"startLocation": meta["start_edge"]},
        headers=single_hdrs,
        actions="SUCCESS",
    )
    ctx.record_q(
        "reachability_all_sources",
        "reachability_all_rows",
        "reachability",
        headers=ctx.tcp_headers(src="10.0.0.0/8", dst=meta["target_dst_prefix"]),
        actions="SUCCESS",
    )
    ctx.record_q(
        "reachability_any_dst",
        "reachability_any_dst_rows",
        "reachability",
        pathConstraints={"startLocation": meta["start_edge"]},
        headers=ctx.tcp_headers(src=meta["start_src_ip"]),
        actions="SUCCESS",
    )
    ctx.record_q("multipathConsistency", "multipath_rows", "multipathConsistency")
    ctx.record_route_policy_stages(
        nodes="spine-01",
        policy="RM_TO_LEAF",
        alt_policy="RM_TO_LEAF_ALT",
        prefix="10.1.0.0/16",
    )
    ctx.record_q("detectLoops", "loops", "detectLoops")
    delta_dir = pathlib.Path(meta["delta_dir"])
    if delta_dir.exists():
        fork_name = f"{ctx.snap_name}_fork"
        fork_ans = {"snapshot": fork_name, "reference_snapshot": ctx.snap_name}

        def _fork_and_diff() -> int:
            ctx.bf.fork_snapshot(  # type: ignore[attr-defined]
                base_name=ctx.snap_name,
                name=fork_name,
                add_files=str(delta_dir),
                overwrite=True,
            )
            return len(
                ctx.bf.q.differentialReachability(  # type: ignore[attr-defined]
                    pathConstraints={"startLocation": meta["start_edge"]},
                    headers=single_hdrs,
                )
                .answer(**fork_ans)
                .frame(),
            )

        ctx.record(
            "differentialReachability_fork",
            "diff_reachability_rows",
            _fork_and_diff,
        )
        ctx.record_q(
            "compareFilters_fork",
            "compare_filters_rows",
            "compareFilters",
            answer_kwargs=fork_ans,
        )
    return ctx.finish()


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
            socket.create_connection((host, port), timeout=1.0),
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
    return stdout, parse_time_l_metrics(jvm_stderr)
