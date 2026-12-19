import pytest

from hier_config import HConfig
from hier_config.models import Platform


@pytest.mark.parametrize(
    ("running_lines", "expected_rollback"),
    (
        (("no logging console",), ("no logging console",)),
        (("logging console",), ("logging console",)),
        ((), ("logging console debugging",)),
    ),
)
def test_logging_console_emergencies_scenarios(
    running_lines: tuple[str, ...],
    expected_rollback: tuple[str, ...],
) -> None:
    platform = Platform.CISCO_IOS
    running = (
        HConfig.from_lines(platform, running_lines)
        if running_lines
        else HConfig.from_text(platform)
    )
    generated = HConfig.from_lines(platform, ("logging console emergencies",))
    remediation = running.remediation(generated)
    assert remediation.to_lines() == ("logging console emergencies",)
    future = running.future(remediation)
    assert future.to_lines() == ("logging console emergencies",)
    rollback = future.remediation(running)
    assert rollback.to_lines() == expected_rollback
    assert not tuple(running.unified_diff(future.future(rollback)))


def test_duplicate_child_router() -> None:
    common_head = (
        "router eigrp EIGRP_INSTANCE",
        " address-family ipv4 unicast autonomous-system 10000",
        "  af-interface default",
        "   passive-interface",
        "  exit-af-interface",
        "  af-interface Vlan100",
        "   no passive-interface",
        "  exit-af-interface",
        "  af-interface GigabitEthernet0/0/1",
        "   no passive-interface",
        "  exit-af-interface",
        "  topology base",
        "   default-metric 1500 100 255 1 1500",
    )
    common_tail = (
        "  exit-af-topology",
        "  network 10.0.0.0",
        " exit-address-family",
    )
    running = HConfig.from_lines(
        Platform.CISCO_IOS, (*common_head, "   redistribute bgp 65001", *common_tail)
    )
    generated = HConfig.from_lines(
        Platform.CISCO_IOS,
        (
            *common_head,
            "   redistribute bgp 65001 route-map ROUTE_MAP_IN",
            *common_tail,
        ),
    )
    assert running.remediation(generated).to_lines() == (
        "router eigrp EIGRP_INSTANCE",
        "  address-family ipv4 unicast autonomous-system 10000",
        "    topology base",
        "      no redistribute bgp 65001",
        "      redistribute bgp 65001 route-map ROUTE_MAP_IN",
    )


@pytest.mark.parametrize(
    ("text", "expected_lines"),
    (
        ("vlan 69,381\n", ("vlan 69", "vlan 381")),
        ("vlan 10-12\n", ("vlan 10", "vlan 11", "vlan 12")),
        ("vlan 44\n name servers\n", ("vlan 44", "  name servers")),
        (
            "vlan internal allocation policy ascending\n",
            ("vlan internal allocation policy ascending",),
        ),
        ("vlan 10,10-12\n", ("vlan 10", "vlan 11", "vlan 12")),
        ("vlan 1-2-3\n", ("vlan 1-2-3",)),
        ("vlan 5-3,7\n", ("vlan 5-3,7",)),
        (
            "interface GigabitEthernet0/1\n switchport trunk allowed vlan 150-166\n",
            ("interface GigabitEthernet0/1", "  switchport trunk allowed vlan 150-166"),
        ),
    ),
)
def test_vlan_parsing_on_load(text: str, expected_lines: tuple[str, ...]) -> None:
    assert HConfig.from_text(Platform.CISCO_IOS, text).to_lines() == expected_lines


@pytest.mark.parametrize(
    ("running", "generated", "expected"),
    (
        ("vlan 10,10-12\n", "vlan 10\nvlan 11\nvlan 12\n", ()),
        (
            "vlan 69,381\n",
            "vlan 69\n name newname\nvlan 381\n",
            ("vlan 69", "  name newname"),
        ),
        (
            "vlan 69,70,71\n",
            "vlan 69,71\nvlan 70\n name MIDDLE\n",
            ("vlan 70", "  name MIDDLE"),
        ),
        ("vlan 69,381,400\n", "vlan 69\nvlan 381\n", ("no vlan 400",)),
        ("", "vlan 10-12,20\n", ("vlan 10", "vlan 11", "vlan 12", "vlan 20")),
        ("vlan 69,381\n", "vlan 69,381\n", ()),
    ),
)
def test_vlan_id_list_remediation(
    running: str, generated: str, expected: tuple[str, ...]
) -> None:
    remediation = (
        HConfig.from_text(Platform.CISCO_IOS, running)
        .remediation(HConfig.from_text(Platform.CISCO_IOS, generated))
        .to_lines()
    )
    assert remediation == expected
