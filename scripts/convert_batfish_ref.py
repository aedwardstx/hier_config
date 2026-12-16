#!/usr/bin/env python3
"""Deterministically convert Batfish testrig + `.ref` fixtures into native JSON.

Produces canonical, byte-identical `testdata/scenarios/<name>.json` files using
native `hier_config` question names and column names, with zero timestamps or
host-specific paths so repeated sync/convert runs are strictly idempotent.
"""

from __future__ import annotations

import argparse
import json
import operator
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TypeAlias

SCHEMA_VERSION = 1

JsonValue: TypeAlias = (
    bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"] | None
)
JsonObject: TypeAlias = dict[str, JsonValue]

RANCID_PLATFORM_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("arista",), "ARISTA_EOS"),
    (("cisco-nx", "nxos"), "CISCO_NXOS"),
    (("cisco-xr", "ios-xr"), "CISCO_XR"),
    (("juniper", "junos"), "JUNIPER_JUNOS"),
    (("fortios", "fortinet"), "FORTINET_FORTIOS"),
    (("vyos",), "VYOS"),
    (("cisco",), "CISCO_IOS"),
)

SYNTAX_PLATFORM_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("!Command: show running-config", "feature "), "CISCO_NXOS"),
    (("config system global", "config system interface"), "FORTINET_FORTIOS"),
    (("set system host-name", "system {"), "JUNIPER_JUNOS"),
    (("set interfaces ", "interfaces {"), "VYOS"),
)

BATFISH_TO_NATIVE_QUESTION: dict[str, str] = {
    "bgpSessionCompatibility": "bgp_session_compatibility",
    "detectLoops": "detect_loops",
    "edges": "layer3_edges",
    "filterLineReachability": "filter_line_reachability",
    "layer3Edges": "layer3_edges",
    "multipathConsistency": "multipath_consistency",
    "ospfSessionCompatibility": "ospf_session_compatibility",
    "reachability": "reachability",
    "routes": "routes",
    "testFilters": "test_filters",
    "traceroute": "traceroute",
    "undefinedReferences": "undefined_references",
    "unusedStructures": "unused_structures",
}

BATFISH_TO_NATIVE_COLUMN: dict[str, str] = {
    "Action": "action",
    "Admin_Distance": "admin_distance",
    "Blocking_Lines": "blocking_lines",
    "Filter_Name": "filter",
    "Interface": "interface",
    "Line_Name": "line_name",
    "Metric": "metric",
    "Network": "network",
    "Next_Hop_IP": "next_hop_ip",
    "Next_Hop_Interface": "next_hop_interface",
    "Node": "node",
    "Protocol": "protocol",
    "Remote_Interface": "remote_interface",
    "Remote_Node": "remote_node",
    "Structure_Name": "structure_name",
    "Structure_Type": "structure_type",
    "Tag": "tag",
    "Unreachable_Line": "unreachable_line",
    "VRF": "vrf",
}

BATFISH_PROTOCOL_MAP: dict[str, str] = {
    "bgp": "ebgp",
    "connected": "connected",
    "ebgp": "ebgp",
    "eigrp": "eigrp",
    "ibgp": "ibgp",
    "isis": "isis",
    "local": "local",
    "ospf": "ospf",
    "rip": "rip",
    "static": "static",
}

BATFISH_DISPOSITION_MAP: dict[str, str] = {
    "ACCEPTED": "accepted",
    "DELIVERED_TO_SUBNET": "delivered_to_subnet",
    "DENIED_IN": "denied_in",
    "DENIED_OUT": "denied_out",
    "EXITS_NETWORK": "exits_network",
    "INSUFFICIENT_INFO": "insufficient_info",
    "LOOP": "loop",
    "NEIGHBOR_UNREACHABLE": "neighbor_unreachable",
    "NO_ROUTE": "no_route",
    "NULL_ROUTED": "null_routed",
}


@dataclass(frozen=True)
class ConvertOptions:
    """Options controlling Batfish `.ref` conversion."""

    name: str
    description: str | None = None
    question: str | None = None
    upstream_ref: str | None = None


def normalize_newlines(text: str) -> str:
    """Normalize CRLF/CR line endings to LF with a single trailing newline."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    return normalized


def _match_rancid_header(head: list[str]) -> str | None:
    for line in head:
        lower = line.lower()
        if "rancid-content-type:" not in lower:
            continue
        for needles, platform in RANCID_PLATFORM_HINTS:
            if any(needle in lower for needle in needles):
                return platform
    return None


def detect_platform(config_text: str) -> str:
    """Infer a canonical `hier_config` `Platform` name from config headers/syntax."""
    head = [line.strip() for line in config_text.splitlines()[:12] if line.strip()]
    if rancid_match := _match_rancid_header(head):
        return rancid_match
    for line in head:
        for prefixes, platform in SYNTAX_PLATFORM_HINTS:
            if line.startswith(prefixes):
                return platform
    return "CISCO_IOS"


def _flatten_batfish_dict(mapping: dict[str, JsonValue]) -> JsonValue:
    name_val = mapping.get("name")
    if isinstance(name_val, str):
        return name_val
    hostname = mapping.get("hostname")
    iface = mapping.get("interface")
    if isinstance(hostname, str) and isinstance(iface, str):
        return f"{hostname}[{iface}]"
    return {k: _flatten_batfish_value(v, k) for k, v in sorted(mapping.items())}


def _flatten_batfish_value(value: JsonValue, native_col: str) -> JsonValue:
    """Normalize Batfish typed JSON cell values into native `hier_config` values."""
    if isinstance(value, str):
        if native_col == "protocol":
            return BATFISH_PROTOCOL_MAP.get(value.lower(), value.lower())
        if native_col == "action":
            return value.lower()
        return value
    if isinstance(value, dict):
        return _flatten_batfish_dict(value)
    if isinstance(value, list):
        return [_flatten_batfish_value(item, native_col) for item in value]
    return value


def _normalize_row(
    raw_row: JsonObject,
    keep_columns: frozenset[str] | None = None,
) -> JsonObject:
    """Convert one Batfish answer row into a canonical native `hier_config` row."""
    out: JsonObject = {}
    for raw_key in sorted(raw_row):
        native_key = BATFISH_TO_NATIVE_COLUMN.get(raw_key, raw_key.lower())
        if keep_columns is not None and native_key not in keep_columns:
            continue
        out[native_key] = _flatten_batfish_value(raw_row[raw_key], native_key)
    return out


def _canonical_sort_rows(rows: list[JsonObject]) -> list[JsonObject]:
    """Sort rows deterministically by their canonical JSON representation."""
    return sorted(rows, key=lambda r: json.dumps(r, sort_keys=True, ensure_ascii=False))


def _load_devices(testrig_dir: Path) -> list[JsonValue]:
    """Read and deterministically sort device configs from `<testrig>/configs/`."""
    configs_dir = testrig_dir / "configs"
    if not configs_dir.is_dir():
        msg = f"testrig configs directory not found: {configs_dir}"
        raise FileNotFoundError(msg)
    devices: list[dict[str, str]] = []
    for path in sorted(configs_dir.iterdir(), key=lambda p: p.name):
        if not path.is_file() or path.name.startswith("."):
            continue
        raw_text = normalize_newlines(path.read_text(encoding="utf-8"))
        devices.append(
            {
                "config": raw_text,
                "name": path.stem,
                "platform": detect_platform(raw_text),
            },
        )
    devices.sort(key=operator.itemgetter("name"))
    return [dict(d) for d in devices]


def _load_hosts(testrig_dir: Path) -> list[JsonValue]:
    """Read and deterministically sort optional Batfish `<testrig>/hosts/*.json`."""
    hosts_dir = testrig_dir / "hosts"
    if not hosts_dir.is_dir():
        return []
    hosts: list[JsonObject] = []
    for path in sorted(hosts_dir.iterdir(), key=lambda p: p.name):
        if not path.is_file() or path.suffix != ".json":
            continue
        raw: JsonValue = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            continue
        host_name = str(raw.get("hostname") or path.stem)
        ifaces = raw.get("hostInterfaces")
        iface_name = "eth0"
        prefix: JsonValue = None
        gw: JsonValue = None
        if isinstance(ifaces, dict) and ifaces:
            iface_name = min(ifaces.keys())
            iface_obj = ifaces[iface_name]
            if isinstance(iface_obj, dict):
                prefix = iface_obj.get("prefix")
                gw = iface_obj.get("gateway")
        entry: JsonObject = {"interface": iface_name, "name": host_name}
        if isinstance(prefix, str) and prefix:
            entry["ipv4_addresses"] = [prefix]
        if isinstance(gw, str) and gw:
            entry["gateway_ipv4"] = gw
        hosts.append(entry)
    hosts.sort(key=lambda h: str(h["name"]))
    return list(hosts)


def _collect_answer_elements(ref_payload: JsonValue) -> list[JsonObject]:
    elements: list[JsonObject] = []
    items = ref_payload if isinstance(ref_payload, list) else [ref_payload]
    for item in items:
        if not isinstance(item, dict):
            continue
        answer_els = item.get("answerElements")
        if isinstance(answer_els, list):
            elements.extend(el for el in answer_els if isinstance(el, dict))
        elif "rows" in item:
            elements.append(item)
    return elements


def _build_expectation(
    native_question: str,
    normalized_rows: list[JsonObject],
) -> JsonObject:
    if native_question == "traceroute" and normalized_rows:
        first = normalized_rows[0]
        raw_disp = first.get("disposition")
        traces = first.get("traces")
        if raw_disp is None and isinstance(traces, list) and traces:
            first_trace = traces[0]
            if isinstance(first_trace, dict):
                raw_disp = first_trace.get("disposition")
        disp_str = str(raw_disp or "").upper()
        return {
            "disposition": BATFISH_DISPOSITION_MAP.get(disp_str, disp_str.lower()),
        }
    if normalized_rows:
        return {
            "min_rows": len(normalized_rows),
            "mode": "subset",
            "rows": list(normalized_rows),
        }
    return {"row_count": 0}


def _extract_checks_from_ref(
    ref_payload: JsonValue,
    question_override: str | None = None,
) -> list[JsonValue]:
    """Convert a parsed Batfish `.ref` JSON payload into native `checks` entries."""
    checks: list[JsonValue] = []
    for elem in _collect_answer_elements(ref_payload):
        raw_q = elem.get("question") or elem.get("questionName") or ""
        raw_question = question_override or str(raw_q).strip()
        native_question = BATFISH_TO_NATIVE_QUESTION.get(raw_question, raw_question)
        if not native_question:
            continue

        raw_rows = elem.get("rows")
        row_dicts = (
            [r for r in raw_rows if isinstance(r, dict)]
            if isinstance(raw_rows, list)
            else []
        )
        keep_cols = (
            frozenset({"network", "node", "protocol"})
            if native_question == "routes"
            else None
        )
        normalized_rows = _canonical_sort_rows(
            [_normalize_row(row, keep_columns=keep_cols) for row in row_dicts],
        )
        params = elem.get("params")
        native_params: JsonObject = (
            {str(k): v for k, v in sorted(params.items())}
            if isinstance(params, dict)
            else {}
        )
        checks.append(
            {
                "expect": _build_expectation(native_question, normalized_rows),
                "params": native_params,
                "question": native_question,
            },
        )
    return checks


def convert_batfish_ref(
    testrig_dir: Path,
    ref_file: Path,
    options: ConvertOptions,
) -> JsonObject:
    """Convert a Batfish testrig directory and `.ref` file into a canonical dict."""
    devices = _load_devices(testrig_dir)
    hosts = _load_hosts(testrig_dir)
    ref_payload: JsonValue = json.loads(ref_file.read_text(encoding="utf-8"))
    checks = _extract_checks_from_ref(ref_payload, question_override=options.question)

    provenance: JsonObject = {
        "license": "Apache-2.0",
        "source": "batfish_ref_converted",
    }
    if options.upstream_ref:
        provenance["upstream_ref"] = Path(options.upstream_ref).as_posix()

    scenario: JsonObject = {
        "checks": checks,
        "description": options.description
        or f"Deterministically converted from Batfish reference fixture '{options.name}'.",
        "devices": devices,
        "name": options.name,
        "provenance": provenance,
        "schema_version": SCHEMA_VERSION,
    }
    if hosts:
        scenario["hosts"] = hosts
    return scenario


def serialize_scenario(scenario: JsonObject) -> str:
    """Serialize a scenario dict to canonical deterministic JSON with trailing LF."""
    return f"{json.dumps(scenario, indent=2, sort_keys=True, ensure_ascii=False)}\n"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Deterministically convert a Batfish testrig + .ref file into a "
            "native hier_config JSON scenario."
        ),
    )
    parser.add_argument(
        "--testrig",
        type=Path,
        required=True,
        help="Path to the Batfish testrig directory containing configs/.",
    )
    parser.add_argument(
        "--ref",
        type=Path,
        required=True,
        help="Path to the Batfish .ref JSON file.",
    )
    parser.add_argument(
        "--name",
        required=True,
        help="Canonical scenario name (e.g. ebgp_basic_routes).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Destination JSON path (e.g. testdata/scenarios/<name>.json).",
    )
    parser.add_argument(
        "--question",
        default=None,
        help="Optional Batfish or native question name override.",
    )
    parser.add_argument(
        "--description",
        default=None,
        help="Optional human-readable scenario description.",
    )
    parser.add_argument(
        "--upstream-ref",
        default=None,
        help="Relative POSIX path of the upstream Batfish ref for provenance.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if --output differs from the regenerated canonical JSON.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for deterministic Batfish `.ref` conversion."""
    args = _parse_args(argv)
    options = ConvertOptions(
        name=args.name,
        description=args.description,
        question=args.question,
        upstream_ref=args.upstream_ref,
    )
    scenario = convert_batfish_ref(args.testrig, args.ref, options)
    rendered = serialize_scenario(scenario)

    if args.check:
        if not args.output.is_file():
            sys.stderr.write(f"missing expected scenario file: {args.output}\n")
            return 1
        existing = args.output.read_text(encoding="utf-8")
        if existing != rendered:
            sys.stderr.write(f"scenario drift detected in {args.output}\n")
            return 1
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
