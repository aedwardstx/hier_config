import pytest

from hier_config import HConfig
from hier_config.child import HConfigChild
from hier_config.models import Platform
from hier_config.platforms.juniper_junos.driver import HConfigDriverJuniperJUNOS


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        ("delete vlans test_vlan vlan-id 100", "set vlans test_vlan vlan-id 100"),
        ("set vlans test_vlan vlan-id 100", "delete vlans test_vlan vlan-id 100"),
    ),
)
def test_negation_swaps_prefixes(raw: str, expected: str) -> None:
    """Negating swaps `set` and `delete` command prefixes."""
    root = HConfig.from_text(Platform.JUNIPER_JUNOS)
    assert HConfigChild(root, raw).negate().text == expected


def test_negation_without_a_prefix_is_an_error() -> None:
    """Text carrying neither prefix cannot be negated."""
    root = HConfig.from_text(Platform.JUNIPER_JUNOS)
    child = HConfigChild(root, "vlans test_vlan vlan-id 100")

    with pytest.raises(ValueError, match="did not start with") as excinfo:
        child.negate()

    message = str(excinfo.value)
    assert "delete " in message
    assert "set " in message


def test_prefixes() -> None:
    """The driver advertises the prefixes the core negates with."""
    driver = HConfigDriverJuniperJUNOS()

    assert driver.declaration_prefix == "set "
    assert driver.negation_prefix == "delete "
