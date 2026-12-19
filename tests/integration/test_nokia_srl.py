import pytest

from hier_config import HConfig, WorkflowRemediation
from hier_config.models import Platform


def test_nokia_srl_basic_remediation() -> None:
    """Test basic Nokia SRL set/delete commands."""
    workflow = WorkflowRemediation(
        HConfig.from_lines(
            Platform.NOKIA_SRL,
            "set interface ethernet-1/1 subinterface 0 ipv4 admin-state enable address 192.168.1.1/24",
        ),
        HConfig.from_lines(
            Platform.NOKIA_SRL,
            "set interface ethernet-1/1 subinterface 0 ipv4 admin-state enable address 192.168.2.1/24",
        ),
    )
    assert workflow.remediation_config_filtered_text() == (
        "delete interface ethernet-1/1 subinterface 0 ipv4 admin-state enable address 192.168.1.1/24\n"
        "set interface ethernet-1/1 subinterface 0 ipv4 admin-state enable address 192.168.2.1/24"
    )


_EMPTY_GEN = (
    "set system name host-name srl-router",
    "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",
)


@pytest.mark.parametrize(
    ("running", "generated", "expected", "check_future"),
    (
        (
            ("set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",),
            (
                "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",
                "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.2/24",
            ),
            ("set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.2/24",),
            False,
        ),
        (
            (
                "set interface ethernet-1/1 description Old Description",
                "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",
            ),
            (
                "set interface ethernet-1/1 description New Description",
                "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",
            ),
            (
                "delete interface ethernet-1/1 description Old Description",
                "set interface ethernet-1/1 description New Description",
            ),
            False,
        ),
        (
            (
                "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",
                "set interface ethernet-1/2 subinterface 0 ipv4 address 10.0.0.1/24",
            ),
            ("set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24",),
            ("delete interface ethernet-1/2 subinterface 0 ipv4 address 10.0.0.1/24",),
            False,
        ),
        (
            (
                "set network-instance default router-id 10.0.0.1",
                "set network-instance default interface ethernet-1/1.0",
            ),
            (
                "set network-instance default router-id 10.0.0.2",
                "set network-instance default interface ethernet-1/1.0",
                "set network-instance mgmt interface mgmt0.0",
            ),
            (
                "delete network-instance default router-id 10.0.0.1",
                "set network-instance default router-id 10.0.0.2",
                "set network-instance mgmt interface mgmt0.0",
            ),
            False,
        ),
        (
            (
                "set system name host-name old-srl-router",
                "set system dns network-instance mgmt",
            ),
            (
                "set system name host-name new-srl-router",
                "set system dns network-instance mgmt",
                "set system ntp network-instance mgmt",
            ),
            (
                "delete system name host-name old-srl-router",
                "set system name host-name new-srl-router",
                "set system ntp network-instance mgmt",
            ),
            False,
        ),
        ((), _EMPTY_GEN, _EMPTY_GEN, True),
        (
            (
                "set routing-policy policy accept-all default-action policy-result accept",
            ),
            (
                "set routing-policy policy accept-all default-action policy-result accept",
                "set routing-policy policy deny-all default-action policy-result reject",
            ),
            ("set routing-policy policy deny-all default-action policy-result reject",),
            False,
        ),
        (
            (
                "set interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8:1::1/64",
            ),
            (
                "set interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8:2::1/64",
            ),
            (
                "delete interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8:1::1/64",
                "set interface ethernet-1/1 subinterface 0 ipv6 address 2001:db8:2::1/64",
            ),
            False,
        ),
    ),
)
def test_nokia_srl_scenarios(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
    *,
    check_future: bool,
) -> None:
    running_config = (
        HConfig.from_lines(Platform.NOKIA_SRL, running)
        if running
        else HConfig.from_text(Platform.NOKIA_SRL)
    )
    remediation = running_config.remediation(
        HConfig.from_lines(Platform.NOKIA_SRL, generated)
    )
    assert remediation.to_lines() == expected
    if check_future:
        assert running_config.future(remediation).to_lines() == expected
