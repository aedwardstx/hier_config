"""Unit tests for `scripts.convert_lab_validation`."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from scripts import convert_lab_validation

if TYPE_CHECKING:
    from pathlib import Path


def test_convert_device_lab_with_cli_outputs_and_connectivity(tmp_path: Path) -> None:
    """Device snapshot converts to schema_version 1 with cli_outputs and probes."""
    lab_dir = tmp_path / "eos_mini_lab"
    (lab_dir / "configs").mkdir(parents=True)
    (lab_dir / "show" / "r1").mkdir(parents=True)
    (lab_dir / "batfish").mkdir(parents=True)
    (lab_dir / "validation").mkdir(parents=True)

    (lab_dir / "configs" / "r1.cfg").write_text(
        "hostname r1\n!\ninterface Ethernet1\n   ip address 10.0.0.1/30\n!\n",
        encoding="utf-8",
    )
    (lab_dir / "show" / "host_nos.txt").write_text(
        json.dumps({"r1": "arista"}),
        encoding="utf-8",
    )
    (lab_dir / "show" / "r1" / "show_ip_route_vrf_all_|_json.txt").write_text(
        json.dumps(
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
            }
        ),
        encoding="utf-8",
    )
    (lab_dir / "show" / "connectivity.yaml").write_text(
        "entries:\n"
        "  - src_hostname: r1\n"
        "    disposition: success\n"
        "    flow:\n"
        "      dst_ip: 10.0.0.2\n"
        "      application: icmp\n",
        encoding="utf-8",
    )
    (lab_dir / "validation" / "sickbay.yaml").write_text(
        "entries:\n  - hostname: r2\n    test_name: test_bgp_rib_routes\n",
        encoding="utf-8",
    )

    out_path = tmp_path / "out" / "lv_eos_mini_lab.json"
    rc = convert_lab_validation.main(["--lab", str(lab_dir), "--output", str(out_path)])
    assert rc == 0

    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1
    assert payload["name"] == "lv_eos_mini_lab"
    assert len(payload["devices"]) == 1
    assert len(payload["devices"][0]["cli_outputs"]) == 1
    assert payload["checks"][0]["question"] == "routes"
    assert len(payload["connectivity_probes"]) == 1


def test_convert_aws_lab_with_ping_and_nmap_probes(tmp_path: Path) -> None:
    """AWS snapshot converts to schema_version 1 with cloud.aws_json and probes."""
    snaps = tmp_path / "snapshots"
    lab_dir = snaps / "aws_mini"
    reg = lab_dir / "aws_configs" / "us-east-1"
    reg.mkdir(parents=True)

    (reg / "Vpcs.json").write_text(
        json.dumps({"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.1.0.0/16"}]}),
        encoding="utf-8",
    )
    (reg / "Subnets.json").write_text(
        json.dumps(
            {
                "Subnets": [
                    {
                        "SubnetId": "sub-1",
                        "VpcId": "vpc-1",
                        "CidrBlock": "10.1.1.0/24",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (reg / "Reservations.json").write_text(
        json.dumps(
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
            }
        ),
        encoding="utf-8",
    )

    show_i1 = lab_dir / "show" / "10.1.1.10"
    show_i1.mkdir(parents=True)
    (show_i1 / "ping_10.1.1.20_-c_1.txt").write_text(
        "PING 10.1.1.20 (10.1.1.20) 56(84) bytes of data.\n"
        "--- 10.1.1.20 ping statistics ---\n"
        "1 packets transmitted, 1 received, 0% packet loss\n",
        encoding="utf-8",
    )
    (show_i1 / "nmap_10.1.1.20_-p_22_-Pn.txt").write_text(
        "Nmap scan report for ip (10.1.1.20)\n22/tcp filtered ssh\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_batch"
    rc = convert_lab_validation.main(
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
    assert rc == 0

    scen = json.loads((out_dir / "lv_aws_mini.json").read_text(encoding="utf-8"))
    assert scen["schema_version"] == 1
    assert scen["cloud"]["aws_json"]["SynthesizeInternet"] is True
    probes = scen["connectivity_probes"]
    assert len(probes) == 2
    by_proto = {p["protocol"]: p["expected_success"] for p in probes}
    assert by_proto == {"icmp": True, "tcp": False}

    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == 1
    assert manifest["count"] == 1
    assert manifest["upstream_commit"] == "deadbeef"
