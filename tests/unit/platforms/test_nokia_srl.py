import pytest

from hier_config import HConfig
from hier_config.child import HConfigChild
from hier_config.models import Platform
from hier_config.platforms.nokia_srl.driver import HConfigDriverNokiaSRL

_SRL_CMD = "interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24"


@pytest.mark.parametrize(
    ("raw", "expected"),
    (
        (f"delete {_SRL_CMD}", f"set {_SRL_CMD}"),
        (f"set {_SRL_CMD}", f"delete {_SRL_CMD}"),
        (_SRL_CMD, _SRL_CMD),
    ),
)
def test_negation(raw: str, expected: str) -> None:
    """Negating swaps `set`/`delete` prefixes and leaves unprefixed lines unchanged."""
    root = HConfig.from_text(Platform.NOKIA_SRL)
    assert HConfigChild(root, raw).negate().text == expected


def test_prefixes() -> None:
    """The driver advertises the prefixes the core negates with."""
    driver = HConfigDriverNokiaSRL()

    assert driver.declaration_prefix == "set "
    assert driver.negation_prefix == "delete "


def test_config_preprocessor() -> None:
    """Test config_preprocessor with hierarchical SRL config."""
    hierarchical_config = """interface {
    ethernet-1/1 {
        subinterface 0 {
            ipv4 {
                admin-state enable
                address 192.168.1.1/24
            }
        }
    }
}
system {
    name {
        host-name srl-router
    }
}"""

    result = HConfigDriverNokiaSRL.config_preprocessor(hierarchical_config)

    assert "set interface ethernet-1/1 subinterface 0 ipv4 admin-state enable" in result
    assert (
        "set interface ethernet-1/1 subinterface 0 ipv4 address 192.168.1.1/24"
        in result
    )
    assert "set system name host-name srl-router" in result
