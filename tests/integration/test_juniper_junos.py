import pytest

from hier_config import HConfig, WorkflowRemediation
from hier_config.models import Platform


def test_junos_basic_remediation() -> None:
    workflow_remediation = WorkflowRemediation(
        HConfig.from_lines(
            Platform.JUNIPER_JUNOS, "set vlans switch_mgmt_10.0.2.0/24 vlan-id 2"
        ),
        HConfig.from_lines(
            Platform.JUNIPER_JUNOS, "set vlans switch_mgmt_10.0.3.0/24 vlan-id 3"
        ),
    )
    assert workflow_remediation.remediation_config_filtered_text() == (
        "delete vlans switch_mgmt_10.0.2.0/24 vlan-id 2\n"
        "set vlans switch_mgmt_10.0.3.0/24 vlan-id 3"
    )


def test_junos_convert_to_set(
    running_config_junos: str,
    generated_config_junos: str,
    remediation_config_flat_junos: str,
) -> None:
    workflow = WorkflowRemediation(
        HConfig.from_text(Platform.JUNIPER_JUNOS, running_config_junos),
        HConfig.from_text(Platform.JUNIPER_JUNOS, generated_config_junos),
    )
    assert workflow.remediation_config_filtered_text() == remediation_config_flat_junos


def test_flat_junos_remediation(
    running_config_flat_junos: str,
    generated_config_flat_junos: str,
    remediation_config_flat_junos: str,
) -> None:
    workflow = WorkflowRemediation(
        HConfig.from_lines(Platform.JUNIPER_JUNOS, running_config_flat_junos),
        HConfig.from_lines(Platform.JUNIPER_JUNOS, generated_config_flat_junos),
    )
    remediation_list = remediation_config_flat_junos.splitlines()
    for line in str(workflow.remediation_config).splitlines():
        assert line in remediation_list


_VLAN_BASE = (
    "set vlans switch_mgmt_10.0.2.0/24 vlan-id 2",
    "set vlans switch_mgmt_10.0.2.0/24 l3-interface irb.2",
)
_VLAN_EXTRA = (
    "set vlans switch_mgmt_10.0.3.0/24 vlan-id 3",
    "set vlans switch_mgmt_10.0.3.0/24 l3-interface irb.3",
)
_XE_LINES = (
    "set interfaces xe-0/0/0 description bb01.lax01:Ethernet2; ID:YT661812121",
    "set interfaces xe-0/0/0 mtu 9160",
    "set interfaces xe-0/0/0 unit 0 family iso",
    "set interfaces xe-0/0/0 unit 0 family mpls",
    "set interfaces xe-0/0/0 unit 0 family inet address 10.0.5.0/31",
    "set interfaces xe-0/0/0 unit 0 family inet6 address 2001:db8:5695::1/64",
)


@pytest.mark.parametrize(
    ("running", "generated", "expected", "check_future"),
    (
        (_VLAN_BASE, (*_VLAN_BASE, *_VLAN_EXTRA), _VLAN_EXTRA, False),
        (
            (*_VLAN_BASE, *_VLAN_EXTRA),
            _VLAN_BASE,
            (
                "delete vlans switch_mgmt_10.0.3.0/24 vlan-id 3",
                "delete vlans switch_mgmt_10.0.3.0/24 l3-interface irb.3",
            ),
            False,
        ),
        (
            ("set interfaces irb unit 2 family inet address 10.0.2.1/24",),
            (
                "set interfaces irb unit 2 family inet address 10.0.2.1/24",
                "set interfaces irb unit 2 family inet filter input TEST",
                "set interfaces irb unit 2 family inet mtu 9000",
                "set interfaces irb unit 2 family inet description switch_mgmt_10.0.2.0/24",
            ),
            (
                "set interfaces irb unit 2 family inet filter input TEST",
                "set interfaces irb unit 2 family inet mtu 9000",
                "set interfaces irb unit 2 family inet description switch_mgmt_10.0.2.0/24",
            ),
            False,
        ),
        (
            ("set interfaces irb unit 3 family inet address 10.0.4.1/16",),
            ("set interfaces irb unit 3 family inet address 10.0.3.1/16",),
            (
                "delete interfaces irb unit 3 family inet address 10.0.4.1/16",
                "set interfaces irb unit 3 family inet address 10.0.3.1/16",
            ),
            False,
        ),
        (
            (
                "set interfaces irb unit 2 family inet address 10.0.2.1/24",
                "set interfaces irb unit 2 family inet disable",
            ),
            ("set interfaces irb unit 2 family inet address 10.0.2.1/24",),
            ("delete interfaces irb unit 2 family inet disable",),
            False,
        ),
        (
            (
                "set firewall family inet filter TEST term 1 from source-address 10.0.0.0/29",
                "set firewall family inet filter TEST term 1 then accept",
            ),
            (
                "set firewall family inet filter TEST term 1 from source-address 10.0.0.0/29",
                "set firewall family inet filter TEST term 1 then accept",
                "set firewall family inet filter TEST term 2 from destination-address 192.168.1.0/24",
                "set firewall family inet filter TEST term 2 then reject",
            ),
            (
                "set firewall family inet filter TEST term 2 from destination-address 192.168.1.0/24",
                "set firewall family inet filter TEST term 2 then reject",
            ),
            False,
        ),
        ((), _XE_LINES, _XE_LINES, True),
        (
            ("set system host-name old-router.example.com",),
            ("set system host-name new-router.example.com",),
            (
                "delete system host-name old-router.example.com",
                "set system host-name new-router.example.com",
            ),
            False,
        ),
    ),
)
def test_junos_scenarios(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
    *,
    check_future: bool,
) -> None:
    running_config = (
        HConfig.from_lines(Platform.JUNIPER_JUNOS, running)
        if running
        else HConfig.from_text(Platform.JUNIPER_JUNOS)
    )
    remediation = running_config.remediation(
        HConfig.from_lines(Platform.JUNIPER_JUNOS, generated)
    )
    assert remediation.to_lines() == expected
    if check_future:
        assert running_config.future(remediation).to_lines() == expected
