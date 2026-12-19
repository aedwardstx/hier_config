"""Tests for HP Comware 5 driver functionality."""

import pytest

from hier_config import WorkflowRemediation, get_hconfig
from hier_config.models import Platform


@pytest.mark.displaced_by("corpus:hp_comware5/negation_prefix")
def test_hp_comware5_negation_prefix() -> None:
    wf = WorkflowRemediation(
        get_hconfig(
            Platform.HP_COMWARE5,
            "interface GigabitEthernet1/0/1\n port link-mode bridge\n"
            " port link-type trunk\n port trunk permit vlan 10 20\n",
        ),
        get_hconfig(
            Platform.HP_COMWARE5,
            "interface GigabitEthernet1/0/1\n port link-mode bridge\n"
            " port link-type trunk\n port trunk permit vlan 10\n",
        ),
    )
    rem_lines = [
        line.cisco_style_text() for line in wf.remediation_config.all_children_sorted()
    ]
    for expected in (
        "interface GigabitEthernet1/0/1",
        "  undo port trunk permit vlan 10 20",
        "  port trunk permit vlan 10",
    ):
        assert expected in rem_lines


@pytest.mark.displaced_by("corpus:hp_comware5/remediation_and_rollback_round_trip")
def test_hp_comware5_remediation_and_rollback_round_trip() -> None:
    running = get_hconfig(
        Platform.HP_COMWARE5,
        "interface Vlan-interface10\n ip address 10.10.10.1 255.255.255.0\n description Management\n",
    )
    intended = get_hconfig(
        Platform.HP_COMWARE5,
        "interface Vlan-interface10\n ip address 10.10.10.254 255.255.255.0\n description Corporate-Mgmt\n",
    )
    rem_text = "\n".join(
        c.cisco_style_text()
        for c in running.config_to_get_to(intended).all_children_sorted()
    )
    rb_text = "\n".join(
        c.cisco_style_text()
        for c in intended.config_to_get_to(running).all_children_sorted()
    )
    assert "undo ip address 10.10.10.1 255.255.255.0" in rem_text
    assert "ip address 10.10.10.254 255.255.255.0" in rem_text
    assert "undo ip address 10.10.10.254 255.255.255.0" in rb_text
    assert "ip address 10.10.10.1 255.255.255.0" in rb_text
