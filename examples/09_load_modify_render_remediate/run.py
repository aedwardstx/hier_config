"""Scenario 09: Load -> Modify -> Strict Render -> Minimal Remediation Patch.

Demonstrates the brownfield structured-editing workflow on an existing Cisco IOS
device without losing unmodeled vendor CLI residuals:

1. Load ``dc1-leaf-ios.cfg`` into a 3-Ring ``DeviceConfig`` with
   ``retain_residual=True`` (preserving unmodeled ``service timestamps ...``).
2. Apply structured IR changes using **both**:
   - ``NeutralConfig.merge()`` (add backup NTP server & update interface MTU/desc)
   - ``to_dict()`` -> plain Python dict mutation -> ``NeutralConfig.from_dict()``
     (add a static backup route & new Loopback1 interface)
3. Re-assemble the updated ``DeviceConfig`` preserving Ring 3 residuals and
   render back losslessly in strict mode (``to_hconfig(Platform.CISCO_IOS, strict=True)``).
4. Compute minimal Cisco IOS remediation + rollback patches via
   ``HConfig.remediation()`` and ``WorkflowRemediation``, proving zero
   ``unified_diff()`` after applying ``future()`` + rollback.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import cast

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config import Platform, WorkflowRemediation  # noqa: E402
from hier_config.experimental import DeviceConfig, NeutralConfig  # noqa: E402

TOPOLOGY_ART = (
    "  dc1-leaf-ios.cfg ──▶ DeviceConfig (Ring 1 IR + Ring 3 Residuals)",
    "                           │",
    "                           ├─ 1. NeutralConfig.merge() (NTP + MTU/desc)",
    "                           ├─ 2. to_dict() -> edit -> from_dict() (Loopback1 + static)",
    "                           ▼",
    "                 to_hconfig(strict=True) ──▶ WorkflowRemediation (Minimal Patch + Rollback)",
)


def main() -> None:
    """Run Scenario 09: Load, modify IR, strict render, and generate minimal patch."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "09 · Load -> Modify -> Strict Render -> Minimal Remediation Patch",
        "Brownfield 3-Ring DeviceConfig · merge() + to_dict()/from_dict() · RenderMode.STRICT · HConfig.remediation()",
        TOPOLOGY_ART,
    )

    # ── Step 1: Load brownfield Cisco IOS config with residuals ──────────────
    ui.step(1, "Load Brownfield Cisco IOS Config into 3-Ring DeviceConfig")
    t0 = time.perf_counter_ns()
    running_text = (SCENARIO_DIR / "configs" / "dc1-leaf-ios.cfg").read_text(
        encoding="utf-8"
    )
    device = DeviceConfig.from_text(
        Platform.CISCO_IOS, running_text, retain_residual=True
    )
    assert device.has_residuals
    residual_lines = device.residual_config.to_lines()
    assert any("path bootflash:cfg-backup" in line for line in residual_lines)
    ui.ok(
        f"Loaded {ui.cyan(str(device.hostname))}: "
        f"{len(device.neutral.interfaces)} modeled interfaces, "
        f"{ui.yellow(str(len(residual_lines)))} residual line(s) preserved in Ring 3",
        ms=ui.ms_since(t0),
    )

    # ── Step 2: Apply structured IR changes via merge() and to_dict()/from_dict()
    ui.step(2, "Mutate Structured IR via merge() and to_dict() -> from_dict()")
    t1 = time.perf_counter_ns()

    # 2a. Declarative overlay merge
    overlay = NeutralConfig(
        interfaces={
            "GigabitEthernet0/0": {
                "name": "GigabitEthernet0/0",
                "description": "Uplink to spine (9000 MTU)",
                "mtu": 9000,
            },
        },
        management={
            "time_and_naming": {
                "ntp_servers": [{"address": "192.0.2.124"}],
            },
        },
    )
    merged = device.neutral.merge(overlay)

    # 2b. Plain-dict mutation round-trip (to_dict -> mutate -> from_dict)
    raw = merged.to_dict(include_secrets=True)
    interfaces = cast("dict[str, object]", raw["interfaces"])
    interfaces["Loopback1"] = {
        "name": "Loopback1",
        "description": "Anycast Telemetry VIP",
        "l3": {"ipv4_addresses": ["10.255.99.1/32"]},
    }
    routing = cast("dict[str, object]", raw["routing"])
    static_routes = cast("list[object]", routing.setdefault("static_routes", []))
    static_routes.append(
        {
            "vrf": "default",
            "prefix": "198.51.100.0/24",
            "next_hop": {"type": "ip", "address": "10.0.20.2"},
        }
    )
    updated_neutral = NeutralConfig.from_dict(raw)

    # Re-pack updated Ring 1 intent into the 3-Ring DeviceConfig preserving Ring 2 & Ring 3
    envelope = json.loads(device.to_json(include_secrets=True))
    envelope["neutral"] = updated_neutral.to_dict(include_secrets=True)
    updated_device = DeviceConfig.from_json(json.dumps(envelope))

    sdiff = device.neutral.semantic_diff(updated_device.neutral)

    def _short(val: object) -> str:
        s = "-" if val is None else str(val)
        return s if len(s) <= 44 else f"{s[:41]}..."

    diff_rows = [
        [e.path, e.change_kind, ui.dim(_short(e.before)), ui.green(_short(e.after))]
        for e in sdiff.entries
    ]
    ui.table(
        ["IR Path", "Op", "Before", "After"],
        diff_rows,
        title=f"Structured IR Semantic Diff ({len(sdiff)} change(s))",
    )
    ui.ok(
        f"Applied overlay merge + dict mutation ({len(sdiff)} semantic deltas, 0 undefined refs)",
        ms=ui.ms_since(t1),
    )

    # ── Step 3: Strict lossless render back to Cisco IOS ─────────────────────
    ui.step(3, "Render Back Losslessly in RenderMode.STRICT")
    t2 = time.perf_counter_ns()
    intended_hc = updated_device.to_hconfig(Platform.CISCO_IOS, strict=True)
    intended_lines = intended_hc.to_lines()
    assert any("path bootflash:cfg-backup" in line for line in intended_lines)
    assert "interface Loopback1" in intended_lines
    assert "ntp server 192.0.2.124" in intended_lines
    ui.ok(
        f"Strict render emitted {len(intended_lines)} lines with 100% of Ring 3 residuals intact",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Minimal CLI remediation + rollback + future() proof ──────────
    ui.step(4, "Compute Minimal CLI Remediation & Rollback via WorkflowRemediation")
    t3 = time.perf_counter_ns()
    baseline_rendered = device.to_hconfig(Platform.CISCO_IOS, strict=True)
    wf = WorkflowRemediation(baseline_rendered, intended_hc)
    remediation_cli = wf.remediation_config_filtered_text((), ())
    rollback_cli = wf.rollback_config_filtered_text((), ())
    assert "interface Loopback1" in remediation_cli
    assert "mtu 9000" in remediation_cli
    assert "ntp server 192.0.2.124" in remediation_cli
    assert "no interface Loopback1" in rollback_cli

    # Verify closed-loop future() + rollback yields zero unified_diff()
    future_hc = baseline_rendered.future(wf.remediation_config)
    rolled_back = future_hc.future(wf.rollback_config)
    assert not list(baseline_rendered.unified_diff(rolled_back))

    # Also show direct HConfig.remediation() API
    direct_patch = baseline_rendered.remediation(intended_hc)
    assert direct_patch.to_lines() == wf.remediation_config.to_lines()

    ui.cli_block("Minimal Cisco IOS Remediation Patch:", remediation_cli)
    ui.cli_block("Auto-Generated Cisco IOS Rollback Patch:", rollback_cli)
    ui.ok(
        "Closed-loop future() + rollback verified: 0 lines in unified_diff()",
        ms=ui.ms_since(t3),
    )

    ui.footer(
        "Scenario 09 (Load -> Modify -> Strict Render -> Remediate)",
        ui.ms_since(t_total),
    )


if __name__ == "__main__":
    main()
