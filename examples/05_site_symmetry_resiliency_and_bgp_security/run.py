"""Scenario 05: Site Symmetry Snowflake Detection, SPOF Resiliency & BGP Route-Leak.

Opens a 7-device multi-site BGP WAN (isomorphic dual-homed twins ``sitea`` and
``siteb``, drifted single-homed snowflake ``sitec``, and Arista EOS transit
cores ``isp-core1`` / ``isp-core2``) via ``Network.open()`` and demonstrates:

1. Converged eBGP/iBGP session compatibility inspection via ``net.routing.bgp_sessions()``.
2. Structural Site Symmetry & Snowflake Detection via ``net.topology.site_symmetry()``
   clustering ``sitea`` + ``siteb`` as isomorphic twins and flagging ``sitec`` as
   a drifted snowflake.
3. Zero-config Resiliency / SPOF scanning via ``net.topology.resiliency()``.
4. BGP Control-Plane Security Audit via ``control_plane_security()`` flagging
   missing ``maximum-prefix`` limits and missing peer authentication on ``sitec-rtr1``.
5. Accidental RFC 1918 BGP Route-Leak Blast-Radius Simulation via
   ``simulate_route_leak()`` measuring propagation from ``sitec-rtr1`` across the WAN.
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
from hier_config.experimental import Network  # noqa: E402

TOPOLOGY_ART = (
    "  [sitea · AS 65101]         [siteb · AS 65102]         [sitec · AS 65103 (SNOWFLAKE)]",
    "  rtr1 ──┐   ┌── rtr2        rtr1 ──┐   ┌── rtr2        rtr1 (SPOF, no max-prefix/MD5)",
    "         ▼   ▼                      ▼   ▼                 │",
    "       isp-core1 ◄──── iBGP ────► isp-core2 ◄─────────────┘ (single uplink to core1)",
)


def main() -> None:
    """Run Scenario 05: Site symmetry, SPOF resiliency & BGP route-leak simulation."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "05 · Site Symmetry Snowflake Detection, SPOF Resiliency & BGP Route-Leak",
        "Bonsai Site Clustering · Zero-Config SPOF Scanner · Control-Plane Security · Blast Radius",
        TOPOLOGY_ART,
    )

    # ── Step 1: Open 7-device WAN & inspect BGP sessions ─────────────────────
    ui.step(1, "Open 7-Device Multi-Site BGP WAN & Verify Peering Sessions")
    t0 = time.perf_counter_ns()
    net = Network.open(SCENARIO_DIR)
    assert len(net) == 7
    bgp = net.routing.bgp_sessions()
    established = bgp.filter(lambda s: s.status.lower() == "unique_match")
    assert len(established) >= 10

    ui.table(
        ["Local Device", "Local AS", "Remote Device", "Remote AS", "Type", "Status"],
        [
            [
                s.node,
                str(s.local_as or "-"),
                s.remote_node or "-",
                str(s.remote_as or "-"),
                s.session_type.upper(),
                ui.green(s.status.upper()),
            ]
            for s in established[:8]
        ],
        title=f"Converged BGP Sessions (showing 8 of {len(established)} compatible sessions)",
    )
    ui.ok(
        f"Verified {len(established)} compatible BGP sessions across {len(net)} routers",
        ms=ui.ms_since(t0),
    )

    # ── Step 2: Site Symmetry & Snowflake Detection ──────────────────────────
    ui.step(2, "Site Symmetry Clustering & Structural Snowflake Detection")
    t1 = time.perf_counter_ns()
    sym = net.topology.site_symmetry(site_delimiter="-")
    sym_rows = sym.rows()
    snowflakes = [r for r in sym_rows if r.get("is_snowflake") is True]
    assert any(r.get("site") == "sitec" for r in snowflakes)

    ui.table(
        ["Site", "Cohort", "Size", "Devices", "Similarity", "Classification"],
        [
            [
                ui.bold(str(r.get("site", ""))),
                str(r.get("cohort_id", "")),
                str(r.get("cohort_size", "")),
                str(r.get("device_count", "")),
                f"{float(r.get('similarity', 1.0)) * 100:.0f}%",
                ui.red("SNOWFLAKE")
                if r.get("is_snowflake")
                else ui.green("ISOMORPHIC TWIN"),
            ]
            for r in sym_rows
        ],
        title="Bonsai Isomorphic Site Symmetry Report",
    )
    ui.ok(
        "Automatically clustered sitea & siteb as isomorphic twins and flagged sitec as a snowflake",
        ms=ui.ms_since(t1),
    )

    # ── Step 3: Zero-Config Resiliency / SPOF Scanner ────────────────────────
    ui.step(3, "Zero-Config Resiliency & Single-Point-of-Failure (SPOF) Scan")
    t2 = time.perf_counter_ns()
    res = net.topology.resiliency()
    res_rows = res.rows()
    assert len(res_rows) > 0

    ui.table(
        ["Node", "Severity", "Blast Radius", "Resource (min_cut == 1)"],
        [
            [
                str(r.get("node", "")),
                ui.red(str(r.get("severity", "HIGH")).upper())
                if str(r.get("severity", "")).lower() == "critical"
                else ui.yellow(str(r.get("severity", "HIGH")).upper()),
                f"{r.get('blast_radius', '?')} device(s)",
                str(r.get("resource", "")),
            ]
            for r in res_rows[:6]
        ],
        title=f"Zero-Config Resiliency Findings ({len(res_rows)} SPOF bridges discovered)",
    )
    ui.ok(
        f"Resiliency scanner surfaced {len(res_rows)} structural risk(s) with zero custom rules",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: BGP Control-Plane Security Audit ─────────────────────────────
    ui.step(4, "BGP Control-Plane Security Audit (max-prefix & MD5 Auth)")
    t3 = time.perf_counter_ns()
    snap = net.preload()
    sec = snap.control_plane_security(check_copp=False)
    sec_rows = sec.rows()
    sitec_findings = [r for r in sec_rows if str(r.get("node", "")) == "sitec-rtr1"]
    assert len(sitec_findings) > 0

    ui.table(
        ["Device", "Peer", "Check", "Severity", "Summary"],
        [
            [
                str(r.get("node", "")),
                str(r.get("peer", "-")),
                ui.cyan(str(r.get("kind", ""))),
                ui.red(str(r.get("severity", "")).upper())
                if str(r.get("severity", "")).lower() == "critical"
                else ui.yellow(str(r.get("severity", "")).upper()),
                str(r.get("summary", ""))[:56],
            ]
            for r in sitec_findings[:6]
        ],
        title=f"Control-Plane Security Findings on sitec-rtr1 ({len(sitec_findings)} issue(s))",
    )
    ui.ok(
        f"Flagged {len(sitec_findings)} missing BGP guardrail(s) on sitec-rtr1 "
        "(missing maximum-prefix & peer auth)",
        ms=ui.ms_since(t3),
    )

    # ── Step 5: Accidental RFC 1918 BGP Route-Leak Blast-Radius Simulation ───
    ui.step(5, "Simulate Accidental RFC 1918 BGP Route Leak from sitec-rtr1")
    t4 = time.perf_counter_ns()
    leak = snap.simulate_route_leak(
        "sitec-rtr1",
        scenario="rfc1918",
        prefix="10.99.0.0/16",
        origin_as=65103,
    )
    leak_rows = leak.rows()
    assert len(leak_rows) > 0

    ui.table(
        ["Affected Router", "Leaked Prefix", "In BGP", "In RIB", "Contained?"],
        [
            [
                str(r.get("affected_node", "")),
                str(r.get("prefix", "")),
                ui.yellow("YES") if r.get("installed_in_bgp") else ui.green("NO"),
                ui.yellow("YES") if r.get("installed_in_rib") else ui.green("NO"),
                ui.green("CONTAINED") if r.get("contained") else ui.red("UNCONTAINED"),
            ]
            for r in leak_rows[:8]
        ],
        title=f"Simulated RFC 1918 Leak (10.99.0.0/16 from AS 65103) — {len(leak_rows)} affected router(s)",
    )
    ui.ok(
        f"Quantified route-leak blast radius from sitec-rtr1 ({len(leak_rows)} impact record(s))",
        ms=ui.ms_since(t4),
    )

    ui.footer(
        "Scenario 05 (Site Symmetry, SPOF & BGP Route-Leak)", ui.ms_since(t_total)
    )


if __name__ == "__main__":
    main()
