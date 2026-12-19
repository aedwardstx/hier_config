"""Unit tests for `scripts.convert_lab_validation`."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts import convert_lab_validation

if TYPE_CHECKING:
    from pathlib import Path


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_convert_device_lab_with_cli_outputs_and_connectivity(tmp_path: Path) -> None:
    lab_dir = tmp_path / "eos_mini_lab"
    for sub in ("configs", "show/r1", "batfish", "validation"):
        (lab_dir / sub).mkdir(parents=True)
    (lab_dir / "configs" / "r1.cfg").write_text(
        "hostname r1\n!\ninterface Ethernet1\n   ip address 10.0.0.1/30\n!\n",
        encoding="utf-8",
    )
    _write_json(lab_dir / "show" / "host_nos.txt", {"r1": "arista"})
    _write_json(
        lab_dir / "show" / "r1" / "show_ip_route_vrf_all_|_json.txt",
        {
            "vrfs": {
                "default": {
                    "routes": {
                        "10.0.0.0/30": {
                            "routeType": "connected",
                            "vias": [{"interface": "Ethernet1"}],
                        }
                    }
                }
            }
        },
    )
    (lab_dir / "show" / "connectivity.yaml").write_text(
        "entries:\n  - src_hostname: r1\n    disposition: success\n"
        "    flow:\n      dst_ip: 10.0.0.2\n      application: icmp\n",
        encoding="utf-8",
    )
    (lab_dir / "validation" / "sickbay.yaml").write_text(
        "entries:\n  - hostname: r2\n    test_name: test_bgp_rib_routes\n",
        encoding="utf-8",
    )

    out_path = tmp_path / "out" / "lv_eos_mini_lab.json"
    assert (
        convert_lab_validation.main(["--lab", str(lab_dir), "--output", str(out_path)])
        == 0
    )
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert (
        payload["schema_version"],
        payload["name"],
        len(payload["devices"]),
        len(payload["devices"][0]["cli_outputs"]),
    ) == (1, "lv_eos_mini_lab", 1, 1)
    assert (payload["checks"][0]["question"], len(payload["connectivity_probes"])) == (
        "routes",
        1,
    )


def test_convert_aws_lab_with_ping_and_nmap_probes(tmp_path: Path) -> None:
    snaps = tmp_path / "snapshots"
    lab_dir = snaps / "aws_mini"
    reg = lab_dir / "aws_configs" / "us-east-1"
    _write_json(
        reg / "Vpcs.json", {"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16"}]}
    )
    _write_json(
        reg / "Subnets.json",
        {
            "Subnets": [
                {"SubnetId": "sub-1", "VpcId": "vpc-1", "CidrBlock": "10.1.1.0/24"}
            ]
        },
    )
    _write_json(
        reg / "Reservations.json",
        {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-1",
                            "SubnetId": "sub-1",
                            "PrivateIpAddress": "10.1.1.10",
                            "State": {"Name": "running"},
                        },
                        {
                            "InstanceId": "i-2",
                            "SubnetId": "sub-1",
                            "PrivateIpAddress": "10.1.1.20",
                            "State": {"Name": "running"},
                        },
                    ]
                }
            ]
        },
    )
    show_i1 = lab_dir / "show" / "10.1.1.10"
    show_i1.mkdir(parents=True)
    (show_i1 / "ping_10.1.1.20_-c_1.txt").write_text(
        "PING 10.1.1.20 (10.1.1.20) 56(84) bytes of data.\n"
        "--- 10.1.1.20 ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss\n",
        encoding="utf-8",
    )
    (show_i1 / "nmap_10.1.1.20_-p_22_-Pn.txt").write_text(
        "Nmap scan report for ip (10.1.1.20)\n22/tcp filtered ssh\n", encoding="utf-8"
    )

    out_dir = tmp_path / "out_batch"
    assert (
        convert_lab_validation.main(
            [
                "--snapshots-dir",
                str(snaps),
                "--output-dir",
                str(out_dir),
                "--write-manifest",
                "--upstream-commit",
                "deadbeef",
            ]
        )
        == 0
    )
    scen = json.loads((out_dir / "lv_aws_mini.json").read_text(encoding="utf-8"))
    assert (
        scen["schema_version"],
        scen["cloud"]["aws_json"]["SynthesizeInternet"],
    ) == (1, True)
    assert {
        p["protocol"]: p["expected_success"] for p in scen["connectivity_probes"]
    } == {"icmp": True, "tcp": False}
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert (
        manifest["schema_version"],
        manifest["count"],
        manifest["upstream_commit"],
    ) == (1, 1, "deadbeef")
