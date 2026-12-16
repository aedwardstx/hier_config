"""Unit tests for deterministic Batfish `.ref` -> native JSON scenario conversion."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts.convert_batfish_ref import (
    ConvertOptions,
    convert_batfish_ref,
    detect_platform,
    main,
    serialize_scenario,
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
