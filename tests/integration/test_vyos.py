import pytest

from hier_config import HConfig, WorkflowRemediation
from hier_config.models import Platform


def test_vyos_basic_remediation() -> None:
    """Test basic VyOS set/delete commands."""
    workflow = WorkflowRemediation(
        HConfig.from_lines(
            Platform.VYOS, "set interfaces ethernet eth0 address 192.168.1.1/24"
        ),
        HConfig.from_lines(
            Platform.VYOS, "set interfaces ethernet eth0 address 192.168.2.1/24"
        ),
    )
    assert workflow.remediation_config_filtered_text() == (
        "delete interfaces ethernet eth0 address 192.168.1.1/24\n"
        "set interfaces ethernet eth0 address 192.168.2.1/24"
    )


_EMPTY_GEN = (
    "set system host-name test-router",
    "set interfaces ethernet eth0 address 192.168.1.1/24",
)


@pytest.mark.parametrize(
    ("running", "generated", "expected", "check_future"),
    (
        (
            ("set interfaces ethernet eth0 address 192.168.1.1/24",),
            (
                "set interfaces ethernet eth0 address 192.168.1.1/24",
                "set interfaces ethernet eth0 address 192.168.1.2/24",
            ),
            ("set interfaces ethernet eth0 address 192.168.1.2/24",),
            False,
        ),
        (
            (
                "set interfaces ethernet eth0 address 192.168.1.1/24",
                "set interfaces ethernet eth0 description Old Description",
            ),
            (
                "set interfaces ethernet eth0 address 192.168.1.1/24",
                "set interfaces ethernet eth0 description New Description",
            ),
            (
                "delete interfaces ethernet eth0 description Old Description",
                "set interfaces ethernet eth0 description New Description",
            ),
            False,
        ),
        (
            (
                "set interfaces ethernet eth0 address 192.168.1.1/24",
                "set interfaces ethernet eth0 description WAN Interface",
                "set interfaces ethernet eth1 address 10.0.0.1/24",
            ),
            (
                "set interfaces ethernet eth0 address 192.168.1.1/24",
                "set interfaces ethernet eth0 description WAN Interface",
            ),
            ("delete interfaces ethernet eth1 address 10.0.0.1/24",),
            False,
        ),
        (
            (
                "set system host-name old-vyos-router",
                "set system domain-name example.com",
            ),
            (
                "set system host-name new-vyos-router",
                "set system domain-name example.com",
                "set system time-zone America/New_York",
            ),
            (
                "delete system host-name old-vyos-router",
                "set system host-name new-vyos-router",
                "set system time-zone America/New_York",
            ),
            False,
        ),
        ((), _EMPTY_GEN, _EMPTY_GEN, True),
        (
            (
                "set nat source rule 10 outbound-interface eth0",
                "set nat source rule 10 source address 192.168.1.0/24",
                "set nat source rule 10 translation address masquerade",
            ),
            (
                "set nat source rule 10 outbound-interface eth0",
                "set nat source rule 10 source address 192.168.2.0/24",
                "set nat source rule 10 translation address masquerade",
            ),
            (
                "delete nat source rule 10 source address 192.168.1.0/24",
                "set nat source rule 10 source address 192.168.2.0/24",
            ),
            False,
        ),
        (
            (
                "set firewall name WAN_LOCAL default-action drop",
                "set firewall name WAN_LOCAL rule 10 action accept",
                "set firewall name WAN_LOCAL rule 10 state established enable",
            ),
            (
                "set firewall name WAN_LOCAL default-action drop",
                "set firewall name WAN_LOCAL rule 10 action accept",
                "set firewall name WAN_LOCAL rule 10 state established enable",
                "set firewall name WAN_LOCAL rule 10 state related enable",
            ),
            ("set firewall name WAN_LOCAL rule 10 state related enable",),
            False,
        ),
        (
            ("set interfaces ethernet eth0 address 2001:db8:1::1/64",),
            ("set interfaces ethernet eth0 address 2001:db8:2::1/64",),
            (
                "delete interfaces ethernet eth0 address 2001:db8:1::1/64",
                "set interfaces ethernet eth0 address 2001:db8:2::1/64",
            ),
            False,
        ),
    ),
)
def test_vyos_scenarios(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
    *,
    check_future: bool,
) -> None:
    running_config = (
        HConfig.from_lines(Platform.VYOS, running)
        if running
        else HConfig.from_text(Platform.VYOS)
    )
    remediation = running_config.remediation(
        HConfig.from_lines(Platform.VYOS, generated)
    )
    assert remediation.to_lines() == expected
    if check_future:
        assert running_config.future(remediation).to_lines() == expected
