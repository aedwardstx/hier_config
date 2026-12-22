"""Unit tests for deterministic Batfish `.ref` -> native JSON scenario conversion."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from scripts.convert_batfish_ref import (
    ConvertOptions,
    JsonObject,
    apply_json_patch,
    apply_merge_patch,
    convert_batfish_ref,
    detect_platform,
    main,
    serialize_scenario,
    sha256_file,
)

if TYPE_CHECKING:
    from pathlib import Path


def _write_sample_testrig(tmp_path: Path) -> tuple[Path, Path]:
    testrig = tmp_path / "testrig"
    configs = testrig / "configs"
    hosts = testrig / "hosts"
    configs.mkdir(parents=True)
    hosts.mkdir(parents=True)
    (configs / "r2.cfg").write_text(
        "!RANCID-CONTENT-TYPE: arista\r\nhostname r2\r\n", encoding="utf-8"
    )
    (configs / "r1.cfg").write_text(
        "!RANCID-CONTENT-TYPE: cisco\nhostname r1\n", encoding="utf-8"
    )
    (hosts / "h1.json").write_text(
        json.dumps(
            {
                "hostname": "h1",
                "hostInterfaces": {
                    "eth0": {"prefix": "10.0.1.10/24", "gateway": "10.0.1.1"}
                },
            }
        ),
        encoding="utf-8",
    )
    ref_file = tmp_path / "routes.ref"
    ref_file.write_text(
        json.dumps(
            {
                "answerElements": [
                    {
                        "question": "routes",
                        "rows": [
                            {
                                "VRF": "default",
                                "Node": {"name": "r2"},
                                "Network": "10.2.2.2/32",
                                "Protocol": "bgp",
                                "Admin_Distance": 20,
                            },
                            {
                                "Protocol": "static",
                                "Network": "0.0.0.0/0",
                                "Node": {"name": "r1"},
                                "VRF": "default",
                            },
                        ],
                    },
                ],
            },
        ),
        encoding="utf-8",
    )
    return testrig, ref_file


def _cli_args(
    testrig: Path, ref_file: Path, name: str, output: Path, *extra: str
) -> list[str]:
    return [
        "--testrig",
        str(testrig),
        "--ref",
        str(ref_file),
        "--name",
        name,
        "--output",
        str(output),
        *extra,
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        ("!RANCID-CONTENT-TYPE: arista\nhostname a\n", "ARISTA_EOS"),
        ("config system global\n set hostname fgt\nend\n", "FORTINET_FORTIOS"),
        ("set system host-name j1\n", "JUNIPER_JUNOS"),
        ("hostname r1\n", "CISCO_IOS"),
    ),
)
def test_detect_platform_from_headers_and_syntax(text: str, expected: str) -> None:
    assert detect_platform(text) == expected


def test_convert_batfish_ref_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    testrig, ref_file = _write_sample_testrig(tmp_path)
    opts = ConvertOptions(name="ebgp_sample", upstream_ref="tests/basic/routes.ref")
    first = serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    assert first == serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    assert first.endswith("\n")
    parsed = json.loads(first)
    assert parsed["schema_version"] == 1
    assert parsed["provenance"] == {
        "license": "Apache-2.0",
        "source": "batfish_ref_converted",
        "upstream_ref": "tests/basic/routes.ref",
    }
    assert [(d["name"], d["platform"]) for d in parsed["devices"]] == [
        ("r1", "CISCO_IOS"),
        ("r2", "ARISTA_EOS"),
    ]
    assert "\r" not in parsed["devices"][1]["config"]
    assert parsed["checks"][0]["question"] == "routes"
    assert parsed["checks"][0]["expect"]["rows"] == [
        {"network": "0.0.0.0/0", "node": "r1", "protocol": "static"},
        {"network": "10.2.2.2/32", "node": "r2", "protocol": "ebgp"},
    ]


def test_cli_write_and_check_mode(tmp_path: Path) -> None:
    testrig, ref_file = _write_sample_testrig(tmp_path)
    out_file = tmp_path / "out" / "sample.json"
    base = _cli_args(testrig, ref_file, "sample", out_file)
    assert main(base) == 0
    assert out_file.is_file()
    assert main([*base, "--check"]) == 0
    out_file.write_text('{"drifted": true}\n', encoding="utf-8")
    assert main([*base, "--check"]) == 1


def test_json_patch_and_merge_patch() -> None:
    doc: JsonObject = {"a/b": {"c~d": 1}, "items": ["x", "y"], "obsolete": True}
    ops: list[JsonObject] = [
        {"op": "replace", "path": "/a~1b/c~0d", "value": 42},
        {"op": "add", "path": "/items/-", "value": "z"},
        {"op": "add", "path": "/items/1", "value": "mid"},
        {"op": "remove", "path": "/items/0"},
        {"op": "remove", "path": "/obsolete"},
        {"op": "add", "path": "/added", "value": {"k": "v"}},
    ]
    assert apply_json_patch(doc, ops) == {
        "a/b": {"c~d": 42},
        "added": {"k": "v"},
        "items": ["mid", "y", "z"],
    }
    assert doc["items"] == ["x", "y"]

    bad_ops: tuple[tuple[JsonObject, str], ...] = (
        ({"op": "move", "path": "/items/0"}, "unsupported JSON Patch op"),
        ({"op": "add", "path": "items", "value": 1}, "invalid JSON Pointer"),
        ({"op": "replace", "path": "/items/5", "value": "b"}, "out of bounds"),
        ({"op": "remove", "path": "/missing"}, "does not exist"),
        ({"op": "remove", "path": ""}, "cannot remove document root"),
    )
    for bad_op, match in bad_ops:
        with pytest.raises(ValueError, match=match):
            apply_json_patch({"items": ["a"]}, [bad_op])

    assert apply_merge_patch(
        {"a": "b", "c": {"d": "e", "f": "g"}, "list": [1, 2]},
        {"a": "z", "c": {"f": None, "h": 9}, "list": [3]},
    ) == {"a": "z", "c": {"d": "e", "h": 9}, "list": [3]}


def test_overrides_dir_applies_rfc6902_and_merge_patch_with_provenance(
    tmp_path: Path,
) -> None:
    testrig, ref_file = _write_sample_testrig(tmp_path)
    overrides_dir = tmp_path / "overrides"
    overrides_dir.mkdir()
    (overrides_dir / "ebgp_sample.override.json").write_text(
        json.dumps(
            {
                "reason": "hier_config rejects BGP routes with local active NEXT_HOP (RFC 4271)",
                "batfish_issue": "#10574",
                "merge_patch": {
                    "description": "Overridden description via RFC 7396 merge_patch"
                },
                "patch": [
                    {"op": "replace", "path": "/checks/0/expect/min_rows", "value": 1},
                    {"op": "remove", "path": "/checks/0/expect/rows/1"},
                ],
            },
        ),
        encoding="utf-8",
    )
    opts = ConvertOptions(
        name="ebgp_sample",
        upstream_ref="tests/basic/routes.ref",
        overrides_dir=overrides_dir,
    )
    first = serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    assert first == serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    parsed = json.loads(first)
    assert parsed["description"] == "Overridden description via RFC 7396 merge_patch"
    assert parsed["checks"][0]["expect"]["min_rows"] == 1
    assert parsed["checks"][0]["expect"]["rows"] == [
        {"network": "0.0.0.0/0", "node": "r1", "protocol": "static"}
    ]
    assert parsed["provenance"]["override_applied"] == {
        "batfish_issue": "#10574",
        "reason": "hier_config rejects BGP routes with local active NEXT_HOP (RFC 4271)",
    }

    unpatched = convert_batfish_ref(
        testrig,
        ref_file,
        ConvertOptions(name="other_scenario", overrides_dir=overrides_dir),
    )
    assert isinstance(unpatched["provenance"], dict)
    assert "override_applied" not in unpatched["provenance"]


def test_cli_manifest_and_overrides_idempotent_and_sorted(tmp_path: Path) -> None:
    testrig, ref_file = _write_sample_testrig(tmp_path)
    overrides_dir = tmp_path / "overrides"
    overrides_dir.mkdir()
    (overrides_dir / "alpha.override.json").write_text(
        json.dumps(
            {
                "reason": "Verify manifest override_applied flag",
                "batfish_issue": "#9999",
                "patch": [],
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "imported"
    commit_sha = "0123456789abcdef0123456789abcdef01234567"
    common = ("--overrides-dir", str(overrides_dir), "--batfish-commit", commit_sha)

    assert (
        main(
            _cli_args(
                testrig,
                ref_file,
                "zeta",
                out_dir / "zeta.json",
                *common,
                "--write-manifest",
            )
        )
        == 0
    )
    alpha_base = _cli_args(
        testrig,
        ref_file,
        "alpha",
        out_dir / "alpha.json",
        *common,
        "--upstream-ref",
        "tests/basic/alpha.ref",
    )
    assert main([*alpha_base, "--write-manifest"]) == 0

    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file()
    first_manifest_bytes = manifest_path.read_text(encoding="utf-8")
    alpha_manifest = [*alpha_base, "--manifest", str(manifest_path)]
    assert main(alpha_manifest) == 0
    assert manifest_path.read_text(encoding="utf-8") == first_manifest_bytes

    expected_sha = sha256_file(ref_file)
    assert json.loads(first_manifest_bytes) == {
        "batfish_commit": commit_sha,
        "scenarios": [
            {
                "name": "alpha",
                "override_applied": True,
                "path": "alpha.json",
                "source_ref_sha256": expected_sha,
                "upstream_ref": "tests/basic/alpha.ref",
            },
            {
                "name": "zeta",
                "override_applied": False,
                "path": "zeta.json",
                "source_ref_sha256": expected_sha,
            },
        ],
        "schema_version": 1,
    }
    assert str(tmp_path) not in first_manifest_bytes
    assert main([*alpha_manifest, "--check"]) == 0
    manifest_path.write_text('{"drifted": true}\n', encoding="utf-8")
    assert main([*alpha_manifest, "--check"]) == 1
