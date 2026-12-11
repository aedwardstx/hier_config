#!/usr/bin/env python3
"""Extract canonical Batfish compatibility test specs into JSON.

This stdlib-only CLI converts three Batfish test sources into a single canonical
JSON specification consumed by ``crates/hier_config_batfish_compat``:

1. Declarative Batfish testrig directories containing ``configs/`` and
   ``questions/*.json`` paired with ``questions/*.ref`` expected answers.
2. Curated upstream Java JUnit test files referencing Batfish question classes
   and Hamcrest assertions.
3. Curated ``pybatfish`` Python test files invoking ``bf.q.<question>(...)``.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias, cast

if TYPE_CHECKING:
    from collections.abc import Sequence

SCHEMA_VERSION = 1

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

QUESTION_CLASS_MAP: dict[str, str] = {
    "org.batfish.question.bgpsessioncompatibility.BgpSessionCompatibilityQuestion": (
        "bgp_session_compatibility"
    ),
    "org.batfish.question.differentialreachability.DifferentialReachabilityQuestion": (
        "differential_reachability"
    ),
    "org.batfish.question.edges.EdgesQuestion": "edges",
    "org.batfish.question.filterlinereachability.FilterLineReachabilityQuestion": (
        "filter_line_reachability"
    ),
    "org.batfish.question.reachability.ReachabilityQuestion": "reachability",
    "org.batfish.question.routes.RoutesQuestion": "routes",
    "org.batfish.question.testfilters.TestFiltersQuestion": "test_filters",
    "org.batfish.question.traceroute.TracerouteQuestion": "traceroute",
    "org.batfish.question.undefinedreferences.UndefinedReferencesQuestion": (
        "undefined_references"
    ),
    "org.batfish.question.unusedstructures.UnusedStructuresQuestion": (
        "unused_structures"
    ),
}

SHORT_QUESTION_MAP: dict[str, str] = {
    "BgpSessionCompatibilityQuestion": "bgp_session_compatibility",
    "DifferentialReachabilityQuestion": "differential_reachability",
    "EdgesQuestion": "edges",
    "FilterLineReachabilityQuestion": "filter_line_reachability",
    "ReachabilityQuestion": "reachability",
    "RoutesQuestion": "routes",
    "TestFiltersQuestion": "test_filters",
    "TracerouteQuestion": "traceroute",
    "UndefinedReferencesQuestion": "undefined_references",
    "UnusedStructuresQuestion": "unused_structures",
    "bgpSessionCompatibility": "bgp_session_compatibility",
    "differentialReachability": "differential_reachability",
    "edges": "edges",
    "filterLineReachability": "filter_line_reachability",
    "reachability": "reachability",
    "routes": "routes",
    "testFilters": "test_filters",
    "traceroute": "traceroute",
    "undefinedReferences": "undefined_references",
    "unusedStructures": "unused_structures",
}

QUESTION_METADATA_KEYS: frozenset[str] = frozenset(
    {"class", "differential", "instance"},
)

JUNIT_TEST_METHOD_RE = re.compile(
    r"@Test\s+(?:public\s+)?void\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*"
    r"(?:throws\s+[A-Za-z0-9_.,\s]+)?\{",
)
JUNIT_QUESTION_RE = re.compile(
    r"\bnew\s+(?P<qclass>[A-Z][A-Za-z0-9_]*Question)\b",
)
JUNIT_DISPOSITION_RE = re.compile(
    r"FlowDisposition\.(?P<disp>[A-Z_]+)",
)
JUNIT_ACTION_RE = re.compile(
    r"LineAction\.(?P<action>PERMIT|DENY)",
)


@dataclass(frozen=True)
class SpecSource:
    """Origin metadata for an extracted Batfish test case."""

    source_kind: str
    source_path: str
    testrig: str | None


@dataclass(frozen=True)
class SpecQuestion:
    """Normalized Batfish question metadata and parameters."""

    question_kind: str
    raw_question_class: str
    description: str
    differential: bool
    parameters: JsonObject


@dataclass(frozen=True)
class CanonicalSpec:
    """Single canonical Batfish compatibility test case."""

    spec_id: str
    source: SpecSource
    question: SpecQuestion
    expected_rows: list[JsonObject]
    assertions: list[JsonObject]

    def to_json_object(self) -> JsonObject:
        """Convert this specification to a JSON-serializable dictionary."""
        return {
            "assertions": list(self.assertions),
            "description": self.question.description,
            "differential": self.question.differential,
            "expected_rows": list(self.expected_rows),
            "parameters": self.question.parameters,
            "question_kind": self.question.question_kind,
            "raw_question_class": self.question.raw_question_class,
            "source_kind": self.source.source_kind,
            "source_path": self.source.source_path,
            "spec_id": self.spec_id,
            "testrig": self.source.testrig,
        }


def _ensure_within_root(path: Path, root: Path) -> Path:
    resolved_root = root.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_root):
        msg = f"Path {path} escapes root directory {root}"
        raise ValueError(msg)
    return resolved_path


def _load_json_object(path: Path) -> JsonObject:
    raw_obj: object = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw_obj, dict):
        msg = f"Expected JSON object in {path}"
        raise TypeError(msg)
    return cast("JsonObject", raw_obj)


def _extract_expected_rows(ref_path: Path) -> list[JsonObject]:
    if not ref_path.is_file():
        return []
    payload = _load_json_object(ref_path)
    elements = payload.get("answerElements")
    if not isinstance(elements, list):
        return []
    rows: list[JsonObject] = []
    for element in elements:
        if not isinstance(element, dict):
            continue
        raw_rows = element.get("rows")
        if not isinstance(raw_rows, list):
            continue
        rows.extend(row for row in raw_rows if isinstance(row, dict))
    return rows


def _extract_question_description(question_payload: JsonObject) -> str:
    instance = question_payload.get("instance")
    if isinstance(instance, dict):
        desc = instance.get("description")
        if isinstance(desc, str):
            return desc
    return ""


def _parse_declarative_question(
    question_path: Path,
    testrig_dir: Path,
    root: Path,
) -> CanonicalSpec:
    resolved_question = _ensure_within_root(question_path, root)
    payload = _load_json_object(resolved_question)
    raw_class = payload.get("class")
    raw_class_str = raw_class if isinstance(raw_class, str) else "unknown"
    question_kind = QUESTION_CLASS_MAP.get(raw_class_str, "unsupported")
    differential = payload.get("differential") is True
    parameters: JsonObject = {
        key: value
        for key, value in sorted(payload.items())
        if key not in QUESTION_METADATA_KEYS
    }
    ref_path = resolved_question.with_suffix(".ref")
    expected_rows = (
        _extract_expected_rows(_ensure_within_root(ref_path, root))
        if ref_path.exists()
        else []
    )
    rel_testrig = testrig_dir.resolve().relative_to(root.resolve()).as_posix()
    rel_source = resolved_question.relative_to(root.resolve()).as_posix()
    spec_id = f"{rel_testrig}/{resolved_question.stem}"
    return CanonicalSpec(
        spec_id=spec_id,
        source=SpecSource(
            source_kind="declarative_ref",
            source_path=rel_source,
            testrig=rel_testrig,
        ),
        question=SpecQuestion(
            question_kind=question_kind,
            raw_question_class=raw_class_str,
            description=_extract_question_description(payload),
            differential=differential,
            parameters=parameters,
        ),
        expected_rows=expected_rows,
        assertions=[],
    )


def extract_declarative_testrigs(testrigs_root: Path) -> list[CanonicalSpec]:
    """Extract canonical specs from Batfish ``questions/*.json`` + ``.ref`` dirs."""
    resolved_root = testrigs_root.resolve()
    specs: list[CanonicalSpec] = []
    for questions_dir in sorted(resolved_root.rglob("questions")):
        if not questions_dir.is_dir():
            continue
        testrig_dir = questions_dir.parent
        if not (testrig_dir / "configs").is_dir():
            continue
        specs.extend(
            _parse_declarative_question(
                question_path,
                testrig_dir,
                resolved_root,
            )
            for question_path in sorted(questions_dir.glob("*.json"))
        )
    return specs


def _extract_brace_block(source: str, open_brace_index: int) -> str:
    depth = 0
    for idx in range(open_brace_index, len(source)):
        char = source[idx]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace_index : idx + 1]
    return source[open_brace_index:]


def _extract_junit_assertions(method_body: str) -> list[JsonObject]:
    dispositions = sorted(
        {match.group("disp") for match in JUNIT_DISPOSITION_RE.finditer(method_body)},
    )
    assertions: list[JsonObject] = [
        {"kind": "flow_disposition", "value": disposition}
        for disposition in dispositions
    ]
    actions = sorted(
        {match.group("action") for match in JUNIT_ACTION_RE.finditer(method_body)},
    )
    assertions.extend({"kind": "line_action", "value": action} for action in actions)
    return assertions


def extract_junit_specs(junit_root: Path) -> list[CanonicalSpec]:
    """Extract curated Batfish question specs from Java JUnit test files."""
    resolved_root = junit_root.resolve()
    specs: list[CanonicalSpec] = []
    for java_file in sorted(resolved_root.rglob("*.java")):
        if not java_file.is_file():
            continue
        resolved_file = _ensure_within_root(java_file, resolved_root)
        content = resolved_file.read_text(encoding="utf-8")
        rel_path = resolved_file.relative_to(resolved_root).as_posix()
        for match in JUNIT_TEST_METHOD_RE.finditer(content):
            method_name = match.group("name")
            body = _extract_brace_block(content, match.end() - 1)
            q_match = JUNIT_QUESTION_RE.search(body)
            if q_match is None:
                continue
            raw_qclass = q_match.group("qclass")
            question_kind = SHORT_QUESTION_MAP.get(raw_qclass, "unsupported")
            assertions = _extract_junit_assertions(body)
            specs.append(
                CanonicalSpec(
                    spec_id=f"junit/{rel_path}::{method_name}",
                    source=SpecSource(
                        source_kind="junit",
                        source_path=rel_path,
                        testrig=None,
                    ),
                    question=SpecQuestion(
                        question_kind=question_kind,
                        raw_question_class=raw_qclass,
                        description=f"Extracted from JUnit method {method_name}",
                        differential=question_kind == "differential_reachability",
                        parameters={},
                    ),
                    expected_rows=[],
                    assertions=assertions,
                ),
            )
    return specs


def _is_none_constant(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _ast_seq_to_json(elts: Sequence[ast.AST]) -> list[JsonValue] | None:
    items: list[JsonValue] = []
    for elt in elts:
        converted = _ast_node_to_json(elt)
        if converted is None and not _is_none_constant(elt):
            return None
        items.append(converted)
    return items


def _ast_dict_to_json(node: ast.Dict) -> JsonObject | None:
    result: JsonObject = {}
    for key_node, val_node in zip(node.keys, node.values, strict=True):
        if not isinstance(key_node, ast.Constant) or not isinstance(
            key_node.value,
            str,
        ):
            return None
        converted_val = _ast_node_to_json(val_node)
        if converted_val is None and not _is_none_constant(val_node):
            return None
        result[key_node.value] = converted_val
    return result


def _ast_node_to_json(node: ast.AST) -> JsonValue | None:
    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return None
    if isinstance(node, (ast.List, ast.Tuple)):
        return _ast_seq_to_json(node.elts)
    if isinstance(node, ast.Dict):
        return _ast_dict_to_json(node)
    return None


def _match_pybatfish_question_call(node: ast.Call) -> tuple[str, JsonObject] | None:
    func = node.func
    if not isinstance(func, ast.Attribute):
        return None
    owner = func.value
    if not isinstance(owner, ast.Attribute) or owner.attr != "q":
        return None
    question_name = func.attr
    params: JsonObject = {}
    for kw in node.keywords:
        if kw.arg is None:
            continue
        literal_val = _ast_node_to_json(kw.value)
        if literal_val is not None or (
            isinstance(kw.value, ast.Constant) and kw.value.value is None
        ):
            params[kw.arg] = literal_val
    return question_name, params


def _extract_pybatfish_specs_from_file(
    py_file: Path,
    resolved_root: Path,
) -> list[CanonicalSpec]:
    resolved_file = _ensure_within_root(py_file, resolved_root)
    tree = ast.parse(resolved_file.read_text(encoding="utf-8"), filename=str(py_file))
    rel_path = resolved_file.relative_to(resolved_root).as_posix()
    specs: list[CanonicalSpec] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
            continue
        call_index = 0
        for subnode in ast.walk(node):
            if not isinstance(subnode, ast.Call):
                continue
            matched = _match_pybatfish_question_call(subnode)
            if matched is None:
                continue
            q_name, params = matched
            call_index += 1
            question_kind = SHORT_QUESTION_MAP.get(q_name, "unsupported")
            suffix = f"#{call_index}" if call_index > 1 else ""
            specs.append(
                CanonicalSpec(
                    spec_id=f"pybatfish/{rel_path}::{node.name}{suffix}",
                    source=SpecSource(
                        source_kind="pybatfish",
                        source_path=rel_path,
                        testrig=None,
                    ),
                    question=SpecQuestion(
                        question_kind=question_kind,
                        raw_question_class=q_name,
                        description=f"Extracted from pybatfish test {node.name}",
                        differential=question_kind == "differential_reachability",
                        parameters=params,
                    ),
                    expected_rows=[],
                    assertions=[],
                ),
            )
    return specs


def extract_pybatfish_specs(pybatfish_root: Path) -> list[CanonicalSpec]:
    """Extract curated Batfish question specs from ``pybatfish`` test files."""
    resolved_root = pybatfish_root.resolve()
    specs: list[CanonicalSpec] = []
    for py_file in sorted(resolved_root.rglob("*.py")):
        if not py_file.is_file():
            continue
        specs.extend(_extract_pybatfish_specs_from_file(py_file, resolved_root))
    return specs


def build_spec_bundle(
    *,
    testrigs_root: Path | None = None,
    junit_root: Path | None = None,
    pybatfish_root: Path | None = None,
) -> JsonObject:
    """Collect and sort canonical Batfish specs from all configured sources."""
    specs: list[CanonicalSpec] = []
    if testrigs_root is not None:
        specs.extend(extract_declarative_testrigs(testrigs_root))
    if junit_root is not None:
        specs.extend(extract_junit_specs(junit_root))
    if pybatfish_root is not None:
        specs.extend(extract_pybatfish_specs(pybatfish_root))
    sorted_specs = sorted(specs, key=lambda item: item.spec_id)
    supported_count = sum(
        1 for spec in sorted_specs if spec.question.question_kind != "unsupported"
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "spec_count": len(sorted_specs),
        "specs": [spec.to_json_object() for spec in sorted_specs],
        "supported_count": supported_count,
        "unsupported_count": len(sorted_specs) - supported_count,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Extract Batfish declarative questions/*.json + .ref directories "
            "and curated JUnit/pybatfish test patterns into canonical JSON specs."
        ),
    )
    parser.add_argument(
        "--testrigs-root",
        type=Path,
        default=None,
        help="Root directory containing Batfish testrigs with configs/ and questions/.",
    )
    parser.add_argument(
        "--junit-root",
        type=Path,
        default=None,
        help="Optional root directory containing curated Batfish JUnit .java tests.",
    )
    parser.add_argument(
        "--pybatfish-root",
        type=Path,
        default=None,
        help="Optional root directory containing curated pybatfish .py tests.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Destination JSON file path (writes to stdout if omitted).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for canonical Batfish test-spec extraction."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if (
        args.testrigs_root is None
        and args.junit_root is None
        and args.pybatfish_root is None
    ):
        parser.error(
            "Specify at least one of --testrigs-root, --junit-root, or "
            "--pybatfish-root.",
        )

    bundle = build_spec_bundle(
        testrigs_root=args.testrigs_root,
        junit_root=args.junit_root,
        pybatfish_root=args.pybatfish_root,
    )
    rendered = json.dumps(bundle, indent=2, sort_keys=True) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
