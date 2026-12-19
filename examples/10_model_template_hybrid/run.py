"""Scenario 10: Hybrid Model + Template Workflow with Schema & Network Verification.

Combines structured ``NeutralConfig`` intent layering with vendor-specific CLI
templating — using **zero** extra runtime dependencies:

1. Load ``data/fabric_base.json`` (global fabric defaults + ``custom`` metadata)
   and ``data/rack01_override.yaml`` (rack-specific interfaces/OSPF/BGP), and
   compose them via ``NeutralConfig.merge()``.
2. Validate the composed intent against ``schemas/neutral_config.v1.schema.json``
   (checking top-level properties, ``additionalProperties: false``, and Rust
   serde validation via ``NeutralConfig.from_dict()``).
3. Render the modeled forwarding & management core via ``to_text(Platform.ARISTA_EOS)``
   and append hardware-specific vendor boilerplate rendered via Python stdlib
   ``string.Template`` (driven by ``composed.custom["fabric"]``).
4. Verify the final hybrid rendered configuration end-to-end through ``Network``
   (zero undefined references, OSPF & BGP sessions up, HTTPS reachability proven,
   and Ring 3 hardware residuals cleanly accounted for).
"""

from __future__ import annotations

import json
import string
import sys
import time
from pathlib import Path
from typing import cast

import yaml

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
REPO_ROOT = EXAMPLES_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config import Platform  # noqa: E402
from hier_config.experimental import (  # noqa: E402
    DeviceConfig,
    Network,
    NetworkAuditSuite,
    NeutralConfig,
    Packet,
)

TOPOLOGY_ART = (
    "  fabric_base.json + rack01_override.yaml ──▶ NeutralConfig.merge()",
    "                                                    │",
    "           ┌────────────────────────────────────────┴──────────────────┐",
    "           ▼                                                           ▼",
    "  neutral_config.v1.schema.json                        eos_vendor_footer.tmpl",
    "  (Schema + Rust Serde Gate)                           (stdlib string.Template)",
    "           └──────────────────────────┬────────────────────────────────┘",
    "                                      ▼",
    "                      Hybrid EOS Config ──▶ Network Verification (vs spine-01)",
)


def validate_against_schema(
    document: dict[str, object],
    schema: dict[str, object],
) -> list[str]:
    """Validate top-level keys and required subfields against neutral_config.v1.schema.json."""
    errors: list[str] = []
    allowed_props = cast("dict[str, object]", schema["properties"])
    if schema.get("additionalProperties") is False:
        unknown = sorted(set(document) - set(allowed_props))
        if unknown:
            errors.append(f"Unexpected top-level properties: {unknown}")

    defs = cast("dict[str, dict[str, object]]", schema.get("$defs", {}))
    interfaces = document.get("interfaces")
    if isinstance(interfaces, dict):
        iface_schema = defs["InterfaceConfig"]
        iface_allowed = set(cast("dict[str, object]", iface_schema["properties"]))
        for name, cfg in interfaces.items():
            if not isinstance(cfg, dict):
                errors.append(f"Interface {name!r} must be an object")
                continue
            if "name" not in cfg:
                errors.append(f"Interface {name!r} missing required 'name'")
            extra = sorted(set(cfg) - iface_allowed)
            if extra:
                errors.append(f"Interface {name!r} has unknown fields: {extra}")

    vrfs = document.get("vrfs")
    if isinstance(vrfs, dict):
        vrf_schema = defs["NeutralVrf"]
        vrf_allowed = set(cast("dict[str, object]", vrf_schema["properties"]))
        for name, cfg in vrfs.items():
            if not isinstance(cfg, dict):
                errors.append(f"VRF {name!r} must be an object")
                continue
            if "name" not in cfg:
                errors.append(f"VRF {name!r} missing required 'name'")
            extra = sorted(set(cfg) - vrf_allowed)
            if extra:
                errors.append(f"VRF {name!r} has unknown fields: {extra}")
    return errors


def main() -> None:
    """Run Scenario 10: Hybrid model + template workflow."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "10 · Hybrid Model + Template Workflow (JSON/YAML + Schema + string.Template)",
        "NeutralConfig.merge() · neutral_config.v1.schema.json · Stdlib Template · Network Gate",
        TOPOLOGY_ART,
    )

    # ── Step 1: Load layered JSON + YAML intent and compose via merge() ──────
    ui.step(1, "Compose Layered JSON + YAML Intent via NeutralConfig.merge()")
    t0 = time.perf_counter_ns()
    base_data = json.loads(
        (SCENARIO_DIR / "data" / "fabric_base.json").read_text(encoding="utf-8"),
    )
    override_data = yaml.safe_load(
        (SCENARIO_DIR / "data" / "rack01_override.yaml").read_text(encoding="utf-8"),
    )
    base_model = NeutralConfig.from_dict(base_data)
    override_model = NeutralConfig.from_dict(override_data)
    composed = base_model.merge(override_model)
    assert composed.hostname == "rack01-leaf-01"
    assert not composed.undefined_references()
    ui.ok(
        f"Composed {ui.cyan(composed.hostname)} from fabric_base.json + rack01_override.yaml "
        f"(custom={composed.custom})",
        ms=ui.ms_since(t0),
    )

    # ── Step 2: Validate against schemas/neutral_config.v1.schema.json ───────
    ui.step(2, "Validate Composed Intent Against neutral_config.v1.schema.json")
    t1 = time.perf_counter_ns()
    schema_path = REPO_ROOT / "schemas" / "neutral_config.v1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    embedded_schema = json.loads(NeutralConfig.json_schema())
    assert schema == embedded_schema

    composed_dict = composed.to_dict()
    schema_errors = validate_against_schema(composed_dict, schema)
    assert not schema_errors, f"Schema validation failed: {schema_errors}"
    # Re-validate via Rust serde strict parser
    _ = NeutralConfig.from_dict(composed_dict)
    ui.ok(
        f"Validated composed dict against {ui.cyan('schemas/neutral_config.v1.schema.json')} "
        f"(matches NeutralConfig.json_schema(), 0 errors)",
        ms=ui.ms_since(t1),
    )

    # ── Step 3: Render modeled core + stdlib string.Template vendor footer ───
    ui.step(3, "Render Modeled EOS Core + Stdlib string.Template Vendor Boilerplate")
    t2 = time.perf_counter_ns()
    modeled_eos = composed.to_text(Platform.ARISTA_EOS)
    tmpl = string.Template(
        (SCENARIO_DIR / "templates" / "eos_vendor_footer.tmpl").read_text(
            encoding="utf-8"
        ),
    )
    custom_fabric = cast("dict[str, object]", (composed.custom or {})["fabric"])
    footer_eos = tmpl.substitute({k: str(v) for k, v in custom_fabric.items()})
    hybrid_eos = f"{modeled_eos.rstrip()}\n!\n{footer_eos.lstrip()}"

    reingested = DeviceConfig.from_text(
        Platform.ARISTA_EOS, hybrid_eos, retain_residual=True
    )
    assert reingested.has_residuals
    ui.cli_block("Rendered Vendor Boilerplate Footer (string.Template):", footer_eos)
    ui.ok(
        f"Hybrid EOS config assembled: {len(modeled_eos.splitlines())} modeled lines + "
        f"{len(footer_eos.splitlines())} template lines ({len(reingested.residual_config.to_lines())} "
        f"hardware residual lines cleanly tracked)",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Verify final hybrid output through Network ───────────────────
    ui.step(4, "Verify Final Hybrid Config End-to-End Through Network")
    t3 = time.perf_counter_ns()
    spine_cfg = (SCENARIO_DIR / "configs" / "spine-01.cfg").read_text(encoding="utf-8")
    net = Network.from_configs(
        {
            "rack01-leaf-01": f"!RANCID-CONTENT-TYPE: arista\n{hybrid_eos}",
            "spine-01": f"!RANCID-CONTENT-TYPE: arista\n{spine_cfg}",
        }
    )
    net.topology.add_layer1_edge("rack01-leaf-01", "Ethernet1", "spine-01", "Ethernet1")
    net.hygiene.undefined_references().assert_empty()

    suite = (
        NetworkAuditSuite()
        .assert_zero_undefined_references("zero_undef_refs")
        .assert_no_forwarding_loops("loop_free")
        .assert_ospf_adjacency(
            "ospf_leaf_spine", "rack01-leaf-01", "spine-01", expected_area=0
        )
        .assert_bgp_adjacency(
            "bgp_leaf_spine",
            "rack01-leaf-01",
            "spine-01",
            expected_as_pair=(65101, 65100),
        )
    )
    report = net.audit(suite)
    report.raise_for_failure()

    trace = net["rack01-leaf-01"].trace(
        Packet.tcp("10.255.10.1", "10.255.10.254", dport=443),
    )
    trace.assert_accepted()

    summary_rows = [
        ["Schema Gate", ui.green("PASS"), "neutral_config.v1.schema.json + Rust serde"],
        ["Undefined References", ui.green("0"), "StructureGraph + Network.hygiene"],
        ["OSPF / BGP Sessions", ui.green("UP / UP"), "Area 0 · AS 65101 <-> AS 65100"],
        [
            "Loopback Reachability",
            ui.green(trace.traces[0].disposition.upper()),
            "10.255.10.1 -> 10.255.10.254:443",
        ],
    ]
    ui.table(
        ["Verification Gate", "Status", "Evidence"],
        summary_rows,
        title="Hybrid Pipeline Verification",
    )
    ui.ok(
        "Final hybrid config passed all schema, control-plane, and dataplane checks",
        ms=ui.ms_since(t3),
    )

    ui.footer("Scenario 10 (Hybrid Model + Template Workflow)", ui.ms_since(t_total))


if __name__ == "__main__":
    main()
