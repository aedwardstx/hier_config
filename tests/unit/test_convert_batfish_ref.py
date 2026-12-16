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

    # Write in reverse alphabetical order to verify deterministic sorting
    (configs / "r2.cfg").write_text(
        "!RANCID-CONTENT-TYPE: arista\r\nhostname r2\r\n",
        encoding="utf-8",
    )
    (configs / "r1.cfg").write_text(
        "!RANCID-CONTENT-TYPE: cisco\nhostname r1\n",
        encoding="utf-8",
    )
    (hosts / "h1.json").write_text(
        json.dumps(
            {
                "hostname": "h1",
                "hostInterfaces": {
                    "eth0": {
                        "prefix": "10.0.1.10/24",
                        "gateway": "10.0.1.1",
                    },
                },
            },
        ),
        encoding="utf-8",
    )

    ref_file = tmp_path / "routes.ref"
    # Intentionally unsorted rows and PascalCase Batfish keys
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


def test_detect_platform_from_headers_and_syntax() -> None:
    """Platform detection maps RANCID headers and vendor syntax deterministically."""
    assert detect_platform("!RANCID-CONTENT-TYPE: arista\nhostname a\n") == "ARISTA_EOS"
    assert (
        detect_platform("config system global\n set hostname fgt\nend\n")
        == "FORTINET_FORTIOS"
    )
    assert detect_platform("set system host-name j1\n") == "JUNIPER_JUNOS"
    assert detect_platform("hostname r1\n") == "CISCO_IOS"


def test_convert_batfish_ref_is_byte_for_byte_deterministic(tmp_path: Path) -> None:
    """Repeated conversions of the same testrig + .ref produce byte-identical JSON."""
    testrig, ref_file = _write_sample_testrig(tmp_path)

    opts = ConvertOptions(
        name="ebgp_sample",
        upstream_ref="tests/basic/routes.ref",
    )
    first = serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    second = serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))

    assert first == second
    assert first.endswith("\n")

    parsed = json.loads(first)
    assert parsed["schema_version"] == 1
    assert parsed["provenance"] == {
        "license": "Apache-2.0",
        "source": "batfish_ref_converted",
        "upstream_ref": "tests/basic/routes.ref",
    }
    # Devices sorted deterministically by name and CRLF normalized to LF
    assert [d["name"] for d in parsed["devices"]] == ["r1", "r2"]
    assert parsed["devices"][0]["platform"] == "CISCO_IOS"
    assert parsed["devices"][1]["platform"] == "ARISTA_EOS"
    assert "\r" not in parsed["devices"][1]["config"]

    # Batfish PascalCase columns & protocols mapped to native hier_config schema
    assert parsed["checks"][0]["question"] == "routes"
    assert parsed["checks"][0]["expect"]["rows"] == [
        {"network": "0.0.0.0/0", "node": "r1", "protocol": "static"},
        {"network": "10.2.2.2/32", "node": "r2", "protocol": "ebgp"},
    ]


def test_cli_write_and_check_mode(tmp_path: Path) -> None:
    """CLI writes canonical JSON and --check passes on identical output, fails on drift."""
    testrig, ref_file = _write_sample_testrig(tmp_path)
    out_file = tmp_path / "out" / "sample.json"

    rc_write = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "sample",
            "--output",
            str(out_file),
        ],
    )
    assert rc_write == 0
    assert out_file.is_file()

    rc_check_ok = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "sample",
            "--output",
            str(out_file),
            "--check",
        ],
    )
    assert rc_check_ok == 0

    out_file.write_text('{"drifted": true}\n', encoding="utf-8")
    rc_check_fail = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "sample",
            "--output",
            str(out_file),
            "--check",
        ],
    )
    assert rc_check_fail == 1


def test_apply_json_patch_rfc6902_ops_and_pointer_escaping() -> None:
    """RFC 6902 add, replace, remove, and ~0/~1 pointer unescaping work deterministically."""
    doc: JsonObject = {
        "a/b": {"c~d": 1},
        "items": ["x", "y"],
        "obsolete": True,
    }
    ops: list[JsonObject] = [
        {"op": "replace", "path": "/a~1b/c~0d", "value": 42},
        {"op": "add", "path": "/items/-", "value": "z"},
        {"op": "add", "path": "/items/1", "value": "mid"},
        {"op": "remove", "path": "/items/0"},
        {"op": "remove", "path": "/obsolete"},
        {"op": "add", "path": "/added", "value": {"k": "v"}},
    ]
    patched = apply_json_patch(doc, ops)
    assert patched == {
        "a/b": {"c~d": 42},
        "added": {"k": "v"},
        "items": ["mid", "y", "z"],
    }
    # Original document is never mutated
    assert doc["items"] == ["x", "y"]


def test_apply_json_patch_rejects_invalid_operations() -> None:
    """Invalid RFC 6902 ops, pointers, or missing targets raise ValueError."""
    doc: JsonObject = {"items": ["a"]}
    with pytest.raises(ValueError, match="unsupported JSON Patch op"):
        apply_json_patch(doc, [{"op": "move", "path": "/items/0"}])
    with pytest.raises(ValueError, match="invalid JSON Pointer"):
        apply_json_patch(doc, [{"op": "add", "path": "items", "value": 1}])
    with pytest.raises(ValueError, match="out of bounds"):
        apply_json_patch(doc, [{"op": "replace", "path": "/items/5", "value": "b"}])
    with pytest.raises(ValueError, match="does not exist"):
        apply_json_patch(doc, [{"op": "remove", "path": "/missing"}])
    with pytest.raises(ValueError, match="cannot remove document root"):
        apply_json_patch(doc, [{"op": "remove", "path": ""}])


def test_apply_merge_patch_rfc7396_semantics() -> None:
    """RFC 7396 merge patch recursively merges objects and deletes null-valued keys."""
    target: JsonObject = {
        "a": "b",
        "c": {"d": "e", "f": "g"},
        "list": [1, 2],
    }
    patch: JsonObject = {
        "a": "z",
        "c": {"f": None, "h": 9},
        "list": [3],
    }
    merged = apply_merge_patch(target, patch)
    assert merged == {
        "a": "z",
        "c": {"d": "e", "h": 9},
        "list": [3],
    }


def test_overrides_dir_applies_rfc6902_and_merge_patch_with_provenance(
    tmp_path: Path,
) -> None:
    """Sidecar <name>.override.json patches scenario and records provenance metadata."""
    testrig, ref_file = _write_sample_testrig(tmp_path)
    overrides_dir = tmp_path / "overrides"
    overrides_dir.mkdir()
    (overrides_dir / "ebgp_sample.override.json").write_text(
        json.dumps(
            {
                "reason": "hier_config rejects BGP routes with local active NEXT_HOP (RFC 4271)",
                "batfish_issue": "#10574",
                "merge_patch": {
                    "description": "Overridden description via RFC 7396 merge_patch",
                },
                "patch": [
                    {
                        "op": "replace",
                        "path": "/checks/0/expect/min_rows",
                        "value": 1,
                    },
                    {
                        "op": "remove",
                        "path": "/checks/0/expect/rows/1",
                    },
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
    second = serialize_scenario(convert_batfish_ref(testrig, ref_file, opts))
    assert first == second

    parsed = json.loads(first)
    assert parsed["description"] == "Overridden description via RFC 7396 merge_patch"
    assert parsed["checks"][0]["expect"]["min_rows"] == 1
    assert parsed["checks"][0]["expect"]["rows"] == [
        {"network": "0.0.0.0/0", "node": "r1", "protocol": "static"},
    ]
    assert parsed["provenance"]["override_applied"] == {
        "batfish_issue": "#10574",
        "reason": "hier_config rejects BGP routes with local active NEXT_HOP (RFC 4271)",
    }

    # Unmatched scenario name gets no override_applied provenance
    no_override_opts = ConvertOptions(
        name="other_scenario",
        overrides_dir=overrides_dir,
    )
    unpatched = convert_batfish_ref(testrig, ref_file, no_override_opts)
    prov = unpatched["provenance"]
    assert isinstance(prov, dict)
    assert "override_applied" not in prov


def test_cli_manifest_and_overrides_idempotent_and_sorted(tmp_path: Path) -> None:
    """CLI --write-manifest / --manifest pins commit, SHA-256, and sorted relative paths."""
    testrig, ref_file = _write_sample_testrig(tmp_path)
    overrides_dir = tmp_path / "overrides"
    overrides_dir.mkdir()
    (overrides_dir / "alpha.override.json").write_text(
        json.dumps(
            {
                "reason": "Verify manifest override_applied flag",
                "batfish_issue": "#9999",
                "patch": [],
            },
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "imported"
    commit_sha = "0123456789abcdef0123456789abcdef01234567"

    # Write 'zeta' first, then 'alpha' to confirm deterministic sorting in manifest.json
    rc_zeta = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "zeta",
            "--output",
            str(out_dir / "zeta.json"),
            "--overrides-dir",
            str(overrides_dir),
            "--batfish-commit",
            commit_sha,
            "--write-manifest",
        ],
    )
    assert rc_zeta == 0

    rc_alpha = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "alpha",
            "--output",
            str(out_dir / "alpha.json"),
            "--overrides-dir",
            str(overrides_dir),
            "--upstream-ref",
            "tests/basic/alpha.ref",
            "--batfish-commit",
            commit_sha,
            "--write-manifest",
        ],
    )
    assert rc_alpha == 0

    manifest_path = out_dir / "manifest.json"
    assert manifest_path.is_file()
    first_manifest_bytes = manifest_path.read_text(encoding="utf-8")

    # Re-run alpha to verify strict byte-for-byte idempotency on both scenario & manifest
    rc_alpha_again = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "alpha",
            "--output",
            str(out_dir / "alpha.json"),
            "--overrides-dir",
            str(overrides_dir),
            "--upstream-ref",
            "tests/basic/alpha.ref",
            "--batfish-commit",
            commit_sha,
            "--manifest",
            str(manifest_path),
        ],
    )
    assert rc_alpha_again == 0
    assert manifest_path.read_text(encoding="utf-8") == first_manifest_bytes

    manifest_data = json.loads(first_manifest_bytes)
    expected_sha = sha256_file(ref_file)
    assert manifest_data == {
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
    # Zero absolute host paths in manifest
    assert str(tmp_path) not in first_manifest_bytes

    # --check passes when scenario and manifest match
    rc_check_ok = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "alpha",
            "--output",
            str(out_dir / "alpha.json"),
            "--overrides-dir",
            str(overrides_dir),
            "--upstream-ref",
            "tests/basic/alpha.ref",
            "--batfish-commit",
            commit_sha,
            "--manifest",
            str(manifest_path),
            "--check",
        ],
    )
    assert rc_check_ok == 0

    # --check fails when manifest drifts
    manifest_path.write_text('{"drifted": true}\n', encoding="utf-8")
    rc_check_drift = main(
        [
            "--testrig",
            str(testrig),
            "--ref",
            str(ref_file),
            "--name",
            "alpha",
            "--output",
            str(out_dir / "alpha.json"),
            "--overrides-dir",
            str(overrides_dir),
            "--upstream-ref",
            "tests/basic/alpha.ref",
            "--batfish-commit",
            commit_sha,
            "--manifest",
            str(manifest_path),
            "--check",
        ],
    )
    assert rc_check_drift == 1
