import pytest

from hier_config import HConfig
from hier_config.child import HConfigChild
from hier_config.models import Platform
from hier_config.platforms.vyos.driver import HConfigDriverVYOS


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        ("delete system host-name router1", "set system host-name router1"),
        ("set system host-name router1", "delete system host-name router1"),
        ("system host-name router1", "system host-name router1"),
    ),
)
def test_negation(raw: str, expected: str) -> None:
    """Negating swaps `set`/`delete` prefixes and leaves unprefixed lines unchanged."""
    root = HConfig.from_text(Platform.VYOS)
    assert HConfigChild(root, raw).negate().text == expected


def test_prefixes() -> None:
    """The driver advertises the prefixes the core negates with."""
    driver = HConfigDriverVYOS()

    assert driver.declaration_prefix == "set "
    assert driver.negation_prefix == "delete "


def test_config_preprocessor() -> None:
    """Test config_preprocessor with hierarchical VyOS config (covers line 26)."""
    hierarchical_config = """interfaces {
    ethernet eth0 {
        address 192.168.1.1/24
        description "WAN Interface"
    }
}
system {
    host-name vyos-router
}"""

    result = HConfigDriverVYOS.config_preprocessor(hierarchical_config)

    # Should convert to set commands
    assert "set interfaces ethernet eth0 address 192.168.1.1/24" in result
    assert "set interfaces ethernet eth0 description" in result
    assert "set system host-name vyos-router" in result
