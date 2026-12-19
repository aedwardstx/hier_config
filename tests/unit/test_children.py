"""Unit tests for HConfigChildren."""

from hier_config import HConfig
from hier_config.models import Platform


def test_rebuild_children_dict(platform_a: Platform) -> None:
    hier = HConfig.from_text(platform_a)
    hier.add_child("interface Vlan2").add_children(
        ("description switch-mgmt-192.168.1.0/24", "ip address 192.168.1.0/24"),
    )
    before = tuple(hier.all_children())
    hier.children.rebuild_mapping()
    assert tuple(hier.all_children()) == before


def test_children_sequence_and_mapping_ops() -> None:
    """Test __setitem__, __contains__, slicing, and __hash__."""
    config = HConfig.from_text(Platform.CISCO_IOS)
    for idx in range(4):
        config.add_child(f"interface GigabitEthernet0/{idx}")

    assert "interface GigabitEthernet0/0" in config.children
    assert "interface GigabitEthernet0/9" not in config.children

    replacement = config.instantiate_child("interface GigabitEthernet0/9")
    config.children[1] = replacement
    assert config.children[1].text == "interface GigabitEthernet0/9"
    assert "interface GigabitEthernet0/9" in config.children

    for sl in (slice(0, 2), slice(1, 3), slice(None, None, 2), slice(None, 2)):
        sliced = config.children[sl]
        assert isinstance(sliced, list)
        assert len(sliced) == 2
    assert config.children[0:2][0].text == "interface GigabitEthernet0/0"

    h1 = hash(config.children)
    assert isinstance(h1, int)
    assert h1 == hash(config.children)


def test_children_equality() -> None:
    """Test HConfigChildren __eq__ across empty, mismatch, and non-children."""
    c1 = HConfig.from_text(Platform.CISCO_IOS)
    c2 = HConfig.from_text(Platform.CISCO_IOS)
    assert c1.children == c2.children

    c1.add_child("interface GigabitEthernet0/0")
    c2.add_child("interface GigabitEthernet0/1")
    assert c1.children != c2.children

    c2.add_child("interface GigabitEthernet0/0")
    assert c1.children != c2.children

    iface = c1.children[0]
    assert iface.children.__eq__("not a children object") is NotImplemented  # pylint: disable=unnecessary-dunder-call # ruff:ignore[unnecessary-dunder-call]
    assert iface.children != "not a children object"


def test_children_clear_delete_and_extend() -> None:
    """Test clear(), delete() (present and absent), and extend()."""
    config = HConfig.from_text(Platform.CISCO_IOS)
    iface1 = config.add_child("interface GigabitEthernet0/0")
    desc = iface1.add_child("description test")
    ip_addr = iface1.add_child("ip address 192.0.2.1 255.255.255.0")

    iface1.children.delete(desc)
    assert len(iface1.children) == 1
    assert iface1.children[0] is ip_addr
    assert "description test" not in iface1.children

    other_child = config.add_child("interface GigabitEthernet0/1").add_child(
        "description other"
    )
    iface1.children.delete(other_child)
    assert len(iface1.children) == 1

    iface1.children.clear()
    assert len(iface1.children) == 0
    assert "ip address 192.0.2.1 255.255.255.0" not in iface1.children

    iface2 = config.add_child("interface GigabitEthernet0/2")
    d2 = iface2.add_child("description test")
    ip2 = iface2.add_child("ip address 192.0.2.1 255.255.255.0")
    iface1.children.extend([d2, ip2])
    assert len(iface1.children) == 2
    assert "description test" in iface1.children
    assert "ip address 192.0.2.1 255.255.255.0" in iface1.children
