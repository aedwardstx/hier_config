"""Unit tests for scripts/generate_neutral_schema.py AST codegen."""

from __future__ import annotations

import importlib
import json
from typing import cast

from hier_config.experimental import _neutral_typed_dicts as td
from scripts import generate_neutral_schema as gen


def _collect_refs(node: object, refs: list[str]) -> None:
    if isinstance(node, dict):
        obj = cast("dict[str, object]", node)
        ref = obj.get("$ref")
        if isinstance(ref, str):
            refs.append(ref)
        for child in obj.values():
            _collect_refs(child, refs)
    elif isinstance(node, list):
        for child in cast("list[object]", node):
            _collect_refs(child, refs)


def test_parse_ir_sources_discovers_all_ring1_domains() -> None:
    catalog = gen.parse_ir_sources()
    for expected in (
        "NeutralConfig",
        "InterfaceConfig",
        "SwitchportConfig",
        "BgpProcess",
        "BgpNeighbor",
        "BgpPeerGroup",
        "BgpIpv6Neighbor",
        "BgpMaximumPrefix",
        "MplsConfig",
        "Srv6Config",
        "MulticastConfig",
        "ManagementConfig",
    ):
        assert expected in catalog.structs, f"missing struct {expected}"
    assert "SwitchportMode" in catalog.enums


def test_generated_json_schema_has_no_dangling_refs_and_strict_objects() -> None:
    catalog = gen.parse_ir_sources()
    schema = cast("dict[str, object]", json.loads(gen.generate_json_schema(catalog)))
    defs = cast("dict[str, dict[str, object]]", schema["$defs"])
    assert len(defs) >= 200

    refs: list[str] = []
    _collect_refs(schema, refs)
    for ref in refs:
        target = ref.removeprefix("#/$defs/")
        assert target in defs, f"dangling $ref: {ref}"

    assert schema["additionalProperties"] is False
    for name, defn in defs.items():
        if defn.get("type") == "object":
            assert defn.get("additionalProperties") is False, (
                f"$defs.{name} must set additionalProperties: false"
            )

    root_props = cast("dict[str, dict[str, object]]", schema["properties"])
    assert root_props["custom"]["additionalProperties"] is True

    sw_mode_enum = cast("list[str]", defs["SwitchportMode"]["enum"])
    assert "dot1q_tunnel" in sw_mode_enum

    bgp_nbr_props = cast("dict[str, object]", defs["BgpNeighbor"]["properties"])
    assert "maximum_prefix" in bgp_nbr_props
    assert "as_override" in bgp_nbr_props

    bgp_v6_props = cast("dict[str, object]", defs["BgpIpv6Neighbor"]["properties"])
    assert "maximum_prefix" in bgp_v6_props
    assert "as_override" in bgp_v6_props


def test_generate_neutral_schema_check_passes_without_drift() -> None:
    assert gen.run(check=True) == 0


def test_generated_typed_dicts_expose_ring1_symbols() -> None:
    reloaded = importlib.reload(td)
    for sym in (
        "NeutralConfigDict",
        "InterfaceConfigDict",
        "SwitchportConfigDict",
        "SwitchportModeLiteral",
        "BgpNeighborDict",
        "BgpIpv6NeighborDict",
        "BgpMaximumPrefixDict",
        "MplsConfigDict",
        "Srv6ConfigDict",
        "MulticastConfigDict",
        "ManagementConfigDict",
        "VrfConfigDict",
        "VlanConfigDict",
    ):
        assert hasattr(reloaded, sym), f"missing TypedDict/Literal symbol {sym}"
