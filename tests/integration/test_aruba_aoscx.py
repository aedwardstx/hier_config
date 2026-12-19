import pytest

from hier_config import HConfig
from hier_config.models import Platform


def _remediation_text(running: str, intended: str) -> str:
    remediation = HConfig.from_text(Platform.ARUBA_AOSCX, running).remediation(
        HConfig.from_text(Platform.ARUBA_AOSCX, intended),
    )
    return "\n".join(line.indented_text() for line in remediation.all_children_sorted())


@pytest.mark.parametrize(
    ("text", "expected"),
    (
        (
            "vlan 1,10\nvlan 100-102\n",
            ("vlan 1", "vlan 10", "vlan 100", "vlan 101", "vlan 102"),
        ),
        ("vlan 10-12\n    name USERS\n", ("vlan 10-12", "  name USERS")),
        ("vlan 10-\n", ("vlan 10-",)),
        (
            "interface 1/1/1\n    vlan trunk allowed ,\n",
            ("interface 1/1/1", "  vlan trunk allowed ,"),
        ),
        (
            (
                "cx-switch# show run\nhostname cx-switch\ncx-switch(config)# interface 1/1/1\n"
                "interface 1/1/1\n    description #P3# Test\ncx-switch(config-if)# vlan trunk allowed 500\n"
            ),
            ("hostname cx-switch", "interface 1/1/1", "  description #P3# Test"),
        ),
    ),
)
def test_aruba_aoscx_parsing(text: str, expected: tuple[str, ...]) -> None:
    config = HConfig.from_text(Platform.ARUBA_AOSCX, text)
    assert (
        tuple(line.indented_text() for line in config.all_children_sorted()) == expected
    )


@pytest.mark.parametrize(
    ("running", "intended", "expected"),
    (
        (
            "interface 1/1/1\n    vlan trunk allowed 20,21,26\n",
            "interface 1/1/1\n    vlan trunk allowed 25,26\n",
            "interface 1/1/1\n  no vlan trunk allowed 20\n  no vlan trunk allowed 21\n  vlan trunk allowed 25",
        ),
        (
            "interface 1/1/1\n    vlan trunk allowed 20-21,26\n",
            "interface 1/1/1\n    vlan trunk allowed 25-26\n",
            "interface 1/1/1\n  no vlan trunk allowed 20\n  no vlan trunk allowed 21\n  vlan trunk allowed 25",
        ),
        (
            "interface lag 1 multi-chassis\n    vlan trunk allowed 554,1520-1522,2236,2240,3232\n",
            "interface lag 1 multi-chassis\n    vlan trunk allowed 554,166,1520-1521,2236,2240,3232\n",
            "interface lag 1 multi-chassis\n  no vlan trunk allowed 1522\n  vlan trunk allowed 166",
        ),
        ("vlan 1,10\n", "vlan 1\nvlan 10\n", ""),
        (
            "interface 1/1/1\n    vlan trunk allowed 20-22,21\n",
            "interface 1/1/1\n    vlan trunk allowed 20\n    vlan trunk allowed 21\n    vlan trunk allowed 22\n",
            "",
        ),
        ("vlan 1,10,20\n", "vlan 1\nvlan 10\n", "no vlan 20"),
        (
            "interface 1/1/1\n    description OLD\n    vlan access 10\ninterface vlan 10\n    ip address 10.0.0.2/24\n",
            "interface 1/1/1\n    description USER-PORT\n    vlan access 20\ninterface vlan 10\n    ip address 10.0.0.3/24\n",
            "interface 1/1/1\n  description USER-PORT\n  vlan access 20\ninterface vlan 10\n  ip address 10.0.0.3/24",
        ),
        (
            "evpn\n    arp-suppression\n    vlan 10\n        rd auto\n    vlan 20\n        rd auto\n",
            "evpn\n    arp-suppression\n    vlan 10\n        rd auto\n    vlan 30\n        rd auto\n",
            "evpn\n  no vlan 20\n  vlan 30\n    rd auto",
        ),
        (
            "interface vxlan 1\n    no shutdown\n    vni 100010\n        vlan 10\n    vni 100020\n        vlan 20\n",
            "interface vxlan 1\n    no shutdown\n    vni 100010\n        vlan 10\n    vni 100030\n        vlan 30\n",
            "interface vxlan 1\n  no vni 100020\n  vni 100030\n    vlan 30",
        ),
    ),
)
def test_aruba_aoscx_remediation(running: str, intended: str, expected: str) -> None:
    assert _remediation_text(running, intended).strip() == expected


def test_aruba_aoscx_orders_new_vlans_before_interfaces() -> None:
    text = _remediation_text(
        "interface 1/1/1\n    vlan access 10\n",
        "vlan 40\n    name NEW\ninterface 1/1/1\n    vlan access 40\n",
    )
    assert text.index("vlan 40") < text.index("interface 1/1/1")
