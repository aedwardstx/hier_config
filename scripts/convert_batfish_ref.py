#!/usr/bin/env python3
"""Deterministically convert Batfish testrig + `.ref` fixtures into native JSON.

Produces canonical, byte-identical `testdata/scenarios/<name>.json` files using
native `hier_config` question names and column names, with zero timestamps or
host-specific paths so repeated sync/convert runs are strictly idempotent.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import operator
import os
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
    overrides_dir: Path | None = None


@dataclass(frozen=True)
class OverrideSpec:
    """Parsed sidecar override file (`<name>.override.json`)."""

    reason: str
    batfish_issue: str | None = None
    patch: tuple[JsonObject, ...] = ()
    merge_patch: JsonObject | None = None


@dataclass(frozen=True)
class ManifestEntry:
    """Single converted scenario entry recorded in `manifest.json`."""

    name: str
    path: str
    source_ref_sha256: str
    override_applied: bool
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


def _clone_json(value: JsonValue) -> JsonValue:
    """Return a deep copy of a JSON-compatible value."""
    if isinstance(value, list):
        return [_clone_json(item) for item in value]
    if isinstance(value, dict):
        return {k: _clone_json(v) for k, v in value.items()}
    return value


def _parse_json_pointer(pointer: str) -> list[str]:
    """Decode an RFC 6901 JSON Pointer into unescaped reference tokens."""
    if not pointer:
        return []
    if not pointer.startswith("/"):
        msg = f"invalid JSON Pointer (must be empty or start with '/'): {pointer!r}"
        raise ValueError(msg)
    return [
        token.replace("~1", "/").replace("~0", "~") for token in pointer[1:].split("/")
    ]


def _parse_array_index(segment: str, length: int, *, allow_end: bool) -> int:
    """Parse an RFC 6901 array index segment against a list of `length`."""
    if allow_end and segment == "-":
        return length
    if not segment.isdigit() or (len(segment) > 1 and segment.startswith("0")):
        msg = f"invalid JSON Pointer array index: {segment!r}"
        raise ValueError(msg)
    idx = int(segment)
    upper = length if allow_end else length - 1
    if idx < 0 or idx > upper:
        msg = f"JSON Pointer array index out of bounds: {idx} (len={length})"
        raise ValueError(msg)
    return idx


def _resolve_parent(root: JsonValue, segments: list[str]) -> JsonValue:
    """Navigate `segments` from `root` and return the target container."""
    current: JsonValue = root
    for segment in segments:
        if isinstance(current, dict):
            if segment not in current:
                msg = f"JSON Pointer object key not found: {segment!r}"
                raise ValueError(msg)
            current = current[segment]
        elif isinstance(current, list):
            idx = _parse_array_index(segment, len(current), allow_end=False)
            current = current[idx]
        else:
            msg = f"cannot traverse non-container at segment {segment!r}"
            raise TypeError(msg)
    return current


def _apply_object_op(
    parent: JsonObject,
    key: str,
    op: str,
    value: JsonValue,
) -> None:
    if op == "add":
        parent[key] = _clone_json(value)
    elif op == "replace":
        if key not in parent:
            msg = f"JSON Patch replace target does not exist: {key!r}"
            raise ValueError(msg)
        parent[key] = _clone_json(value)
    elif op == "remove":
        if key not in parent:
            msg = f"JSON Patch remove target does not exist: {key!r}"
            raise ValueError(msg)
        del parent[key]


def _apply_list_op(
    parent: list[JsonValue],
    token: str,
    op: str,
    value: JsonValue,
) -> None:
    if op == "add":
        idx = _parse_array_index(token, len(parent), allow_end=True)
        parent.insert(idx, _clone_json(value))
    elif op == "replace":
        idx = _parse_array_index(token, len(parent), allow_end=False)
        parent[idx] = _clone_json(value)
    elif op == "remove":
        idx = _parse_array_index(token, len(parent), allow_end=False)
        parent.pop(idx)


def _apply_single_patch_op(document: JsonValue, operation: JsonObject) -> JsonValue:
    op = operation.get("op")
    path = operation.get("path")
    if not isinstance(op, str) or op not in {"add", "replace", "remove"}:
        msg = f"unsupported JSON Patch op: {op!r}"
        raise ValueError(msg)
    if not isinstance(path, str):
        msg = f"JSON Patch operation missing string 'path': {operation!r}"
        raise TypeError(msg)
    if op in {"add", "replace"} and "value" not in operation:
        msg = f"JSON Patch '{op}' operation missing 'value': {operation!r}"
        raise ValueError(msg)

    value = operation.get("value")
    segments = _parse_json_pointer(path)
    if not segments:
        if op == "remove":
            msg = "JSON Patch cannot remove document root"
            raise ValueError(msg)
        return _clone_json(value)

    parent = _resolve_parent(document, segments[:-1])
    last = segments[-1]
    if isinstance(parent, dict):
        _apply_object_op(parent, last, op, value)
    elif isinstance(parent, list):
        _apply_list_op(parent, last, op, value)
    else:
        msg = f"JSON Patch parent at {path!r} is not an object or array"
        raise TypeError(msg)
    return document


def apply_json_patch(
    document: JsonValue,
    operations: list[JsonObject] | tuple[JsonObject, ...],
) -> JsonValue:
    """Apply RFC 6902 JSON Patch (`add`, `replace`, `remove`) deterministically."""
    result = _clone_json(document)
    for operation in operations:
        result = _apply_single_patch_op(result, operation)
    return result


def apply_merge_patch(target: JsonValue, patch: JsonValue) -> JsonValue:
    """Apply an RFC 7396 JSON Merge Patch deterministically."""
    if not isinstance(patch, dict):
        return _clone_json(patch)
    result: JsonObject = (
        {k: _clone_json(v) for k, v in target.items()}
        if isinstance(target, dict)
        else {}
    )
    for key in sorted(patch):
        val = patch[key]
        if val is None:
            result.pop(key, None)
        else:
            result[key] = apply_merge_patch(result.get(key), val)
    return result


def load_override(overrides_dir: Path, scenario_name: str) -> OverrideSpec | None:
    """Load `<overrides_dir>/<scenario_name>.override.json` if it exists."""
    override_path = overrides_dir / f"{scenario_name}.override.json"
    if not override_path.is_file():
        return None
    raw: JsonValue = json.loads(override_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        msg = f"override file must contain a JSON object: {override_path}"
        raise TypeError(msg)

    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        msg = f"override file missing non-empty string 'reason': {override_path}"
        raise ValueError(msg)

    batfish_issue = raw.get("batfish_issue")
    if batfish_issue is not None and not isinstance(batfish_issue, str):
        msg = f"override 'batfish_issue' must be a string: {override_path}"
        raise TypeError(msg)

    raw_patch = raw.get("patch")
    patch_ops: list[JsonObject] = []
    if raw_patch is not None:
        if not isinstance(raw_patch, list) or not all(
            isinstance(op, dict) for op in raw_patch
        ):
            msg = f"override 'patch' must be a list of JSON objects: {override_path}"
            raise TypeError(msg)
        patch_ops = [op for op in raw_patch if isinstance(op, dict)]

    raw_merge = raw.get("merge_patch")
    if raw_merge is not None and not isinstance(raw_merge, dict):
        msg = f"override 'merge_patch' must be a JSON object: {override_path}"
        raise TypeError(msg)

    return OverrideSpec(
        reason=reason,
        batfish_issue=batfish_issue,
        patch=tuple(patch_ops),
        merge_patch=raw_merge,
    )


def apply_override(scenario: JsonObject, override: OverrideSpec) -> JsonObject:
    """Apply an `OverrideSpec` to a scenario dict and record provenance metadata."""
    patched: JsonValue = _clone_json(scenario)
    if override.merge_patch is not None:
        patched = apply_merge_patch(patched, override.merge_patch)
    if override.patch:
        patched = apply_json_patch(patched, override.patch)
    if not isinstance(patched, dict):
        msg = "override result must remain a JSON object"
        raise TypeError(msg)

    raw_prov = patched.get("provenance")
    provenance: JsonObject = dict(raw_prov) if isinstance(raw_prov, dict) else {}
    override_meta: JsonObject = {"reason": override.reason}
    if override.batfish_issue is not None:
        override_meta["batfish_issue"] = override.batfish_issue
    provenance["override_applied"] = override_meta
    patched["provenance"] = provenance
    return patched


def sha256_file(path: Path) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file's raw bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def relative_posix_path(target: Path, base_dir: Path) -> str:
    """Return a deterministic relative POSIX path from `base_dir` to `target`."""
    rel = os.path.relpath(target.resolve(), base_dir.resolve())
    return Path(rel).as_posix()


def _entry_to_json(entry: ManifestEntry) -> JsonObject:
    record: JsonObject = {
        "name": entry.name,
        "override_applied": entry.override_applied,
        "path": entry.path,
        "source_ref_sha256": entry.source_ref_sha256,
    }
    if entry.upstream_ref is not None:
        record["upstream_ref"] = entry.upstream_ref
    return record


def _load_existing_manifest(
    manifest_path: Path,
) -> tuple[str | None, dict[str, JsonObject]]:
    if not manifest_path.is_file():
        return None, {}
    raw: JsonValue = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return None, {}

    prev_commit = raw.get("batfish_commit")
    commit = prev_commit if isinstance(prev_commit, str) else None
    entries: dict[str, JsonObject] = {}
    prev_scenarios = raw.get("scenarios")
    if isinstance(prev_scenarios, list):
        for item in prev_scenarios:
            if isinstance(item, dict) and isinstance(item.get("path"), str):
                entries[str(item["path"])] = dict(item)
    return commit, entries


def update_manifest(
    manifest_path: Path,
    entry: ManifestEntry,
    *,
    batfish_commit: str | None = None,
) -> JsonObject:
    """Build or update a deterministic sorted `manifest.json` payload."""
    prev_commit, existing_entries = _load_existing_manifest(manifest_path)
    resolved_commit = batfish_commit if batfish_commit is not None else prev_commit
    existing_entries[entry.path] = _entry_to_json(entry)
    sorted_scenarios: list[JsonValue] = [
        existing_entries[key] for key in sorted(existing_entries)
    ]
    return {
        "batfish_commit": resolved_commit,
        "schema_version": SCHEMA_VERSION,
        "scenarios": sorted_scenarios,
    }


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
    if options.overrides_dir is not None:
        override = load_override(options.overrides_dir, options.name)
        if override is not None:
            scenario = apply_override(scenario, override)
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
        "--overrides-dir",
        type=Path,
        default=None,
        help="Optional directory containing <name>.override.json sidecar overlays.",
    )
    parser.add_argument(
        "--batfish-commit",
        default=None,
        help="Optional upstream Batfish Git commit SHA to pin in manifest.json.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional path to manifest.json to write or update.",
    )
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="Write or update manifest.json in the output directory.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if --output differs from the regenerated canonical JSON.",
    )
    return parser.parse_args(argv)


def _check_file_matches(path: Path, expected: str, label: str) -> bool:
    if not path.is_file():
        sys.stderr.write(f"missing expected {label} file: {path}\n")
        return False
    if path.read_text(encoding="utf-8") != expected:
        sys.stderr.write(f"{label} drift detected in {path}\n")
        return False
    return True


def _resolve_manifest_path(args: argparse.Namespace) -> Path | None:
    if args.manifest is not None:
        return Path(args.manifest)
    if args.write_manifest:
        return Path(args.output).parent / "manifest.json"
    return None


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for deterministic Batfish `.ref` conversion."""
    args = _parse_args(argv)
    options = ConvertOptions(
        name=args.name,
        description=args.description,
        question=args.question,
        upstream_ref=args.upstream_ref,
        overrides_dir=args.overrides_dir,
    )
    scenario = convert_batfish_ref(args.testrig, args.ref, options)
    rendered = serialize_scenario(scenario)

    manifest_path = _resolve_manifest_path(args)
    rendered_manifest: str | None = None
    if manifest_path is not None:
        raw_prov = scenario.get("provenance")
        override_applied = isinstance(raw_prov, dict) and "override_applied" in raw_prov
        entry = ManifestEntry(
            name=args.name,
            path=relative_posix_path(args.output, manifest_path.parent),
            source_ref_sha256=sha256_file(args.ref),
            override_applied=override_applied,
            upstream_ref=Path(args.upstream_ref).as_posix()
            if args.upstream_ref
            else None,
        )
        manifest_payload = update_manifest(
            manifest_path,
            entry,
            batfish_commit=args.batfish_commit,
        )
        rendered_manifest = serialize_scenario(manifest_payload)

    if args.check:
        if not _check_file_matches(args.output, rendered, "scenario"):
            return 1
        if (
            manifest_path is not None
            and rendered_manifest is not None
            and not _check_file_matches(manifest_path, rendered_manifest, "manifest")
        ):
            return 1
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    if manifest_path is not None and rendered_manifest is not None:
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(rendered_manifest, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
