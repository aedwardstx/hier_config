"""Tests for Arista EOS driver functionality."""

import pytest

from hier_config import WorkflowRemediation, get_hconfig, get_hconfig_fast_load
from hier_config.models import Platform


@pytest.mark.displaced_by(
    "rust:tests/driver_arista_eos.rs::test_arista_eos_per_line_sub_strips_metadata"
)
def test_arista_eos_per_line_sub_strips_metadata() -> None:
    config = get_hconfig(
        Platform.ARISTA_EOS,
        "! Last configuration change at Mon Jan 1 00:00:00 2024\n"
        "Building configuration...\nCurrent configuration : 1234 bytes\n"
        "! NVRAM config last updated at Mon Jan 1 00:00:00 2024\n"
        "version 4.28.0F\ninterface Ethernet1\n description uplink\nend\n",
    )
    lines = [child.cisco_style_text() for child in config.all_children()]
    for absent in ("Building configuration...", "version 4.28.0F", "end"):
        assert absent not in lines
    for present in ("interface Ethernet1", "  description uplink"):
        assert present in lines


@pytest.mark.displaced_by(
    "rust:tests/driver_arista_eos.rs::test_arista_eos_bgp_sectional_exiting"
)
def test_arista_eos_bgp_sectional_exiting() -> None:
    cfg = get_hconfig_fast_load(
        Platform.ARISTA_EOS,
        (
            "router bgp 65001",
            " address-family ipv4",
            "  neighbor 10.0.0.1 activate",
            " template peer-policy PEER-POLICY-1",
            "  route-map RM-IN in",
            " template peer-session PEER-SESSION-1",
            "  password 7 secret",
        ),
    )
    exits = {child.text: child.sectional_exit for child in cfg.all_children()}
    assert {
        k: exits[k]
        for k in (
            "router bgp 65001",
            "address-family ipv4",
            "template peer-policy PEER-POLICY-1",
            "template peer-session PEER-SESSION-1",
            "neighbor 10.0.0.1 activate",
        )
    } == {
        "router bgp 65001": "exit",
        "address-family ipv4": "exit-address-family",
        "template peer-policy PEER-POLICY-1": "exit-peer-policy",
        "template peer-session PEER-SESSION-1": "exit-peer-session",
        "neighbor 10.0.0.1 activate": None,
    }


@pytest.mark.displaced_by("corpus:arista_eos/remediation_and_rollback")
def test_arista_eos_remediation_and_rollback() -> None:
    workflow = WorkflowRemediation(
        get_hconfig(
            Platform.ARISTA_EOS,
            "interface Ethernet1\n description legacy-link\n switchport access vlan 10\n"
            "router bgp 65000\n router-id 1.1.1.1\n neighbor 10.0.0.1 remote-as 65001\n",
        ),
        get_hconfig(
            Platform.ARISTA_EOS,
            "interface Ethernet1\n description upgraded-link\n switchport access vlan 20\n"
            "router bgp 65000\n router-id 1.1.1.1\n neighbor 10.0.0.2 remote-as 65002\n",
        ),
    )
    rem_lines = [
        line.cisco_style_text()
        for line in workflow.remediation_config.all_children_sorted()
    ]
    rb_lines = [
        line.cisco_style_text()
        for line in workflow.rollback_config.all_children_sorted()
    ]
    for expected in (
        "interface Ethernet1",
        "  description upgraded-link",
        "  switchport access vlan 20",
    ):
        assert expected in rem_lines
    for expected in (
        "interface Ethernet1",
        "  description legacy-link",
        "  switchport access vlan 10",
    ):
        assert expected in rb_lines
