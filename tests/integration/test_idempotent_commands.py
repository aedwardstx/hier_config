import pytest

from hier_config import HConfig
from hier_config.constructors import get_hconfig_fast_generic_load
from hier_config.models import IdempotentCommandsRule, MatchRule, Platform
from hier_config.platforms.driver_base import HConfigDriverRules
from hier_config.platforms.generic.driver import HConfigDriverGeneric


def _make_driver(rules: list[IdempotentCommandsRule]) -> HConfigDriverGeneric:
    driver = HConfigDriverGeneric()
    driver.rules = HConfigDriverRules(idempotent_commands=rules)
    return driver


@pytest.mark.parametrize(
    ("running", "generated", "expected"),
    (
        (
            ("client 10.1.1.1 server-key KEY_OLD",),
            ("client 10.1.1.1 server-key KEY_NEW",),
            ("client 10.1.1.1 server-key KEY_NEW",),
        ),
        (
            ("client 10.1.1.1 server-key KEY1", "client 10.2.2.2 server-key KEY2"),
            ("client 10.1.1.1 server-key KEY1",),
            ("no client 10.2.2.2 server-key KEY2",),
        ),
    ),
)
def test_parameterized_regex_idempotent(
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    driver = _make_driver(
        [
            IdempotentCommandsRule(
                match_rules=(MatchRule(re_search=r"^client (\S+) server-key"),)
            )
        ],
    )
    assert (
        HConfig.from_lines(driver, running)
        .remediation(HConfig.from_lines(driver, generated))
        .to_lines()
        == expected
    )


def test_bgp_neighbor_regex_idempotent() -> None:
    running = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            "router bgp 1001",
            "  neighbor 40.0.0.0 remote-as 33001",
            "  neighbor 40.0.0.17 remote-as 1002",
            "  neighbor 40.0.0.8 remote-as 2002",
        ),
    )
    generated = HConfig.from_lines(
        Platform.CISCO_XR,
        (
            "router bgp 1001",
            "  neighbor 40.0.0.0 remote-as 44001",
            "  neighbor 1000:: remote-as 2001",
            "  neighbor 1000::8 remote-as 2002",
        ),
    )
    lines = running.remediation(generated).to_lines()
    for expected in (
        "  neighbor 40.0.0.0 remote-as 44001",
        "  neighbor 1000:: remote-as 2001",
        "  neighbor 1000::8 remote-as 2002",
        "  no neighbor 40.0.0.17 remote-as 1002",
        "  no neighbor 40.0.0.8 remote-as 2002",
    ):
        assert expected in lines


def test_startswith_rules_do_not_cross_contaminate() -> None:
    driver = _make_driver(
        [
            IdempotentCommandsRule(
                match_rules=(MatchRule(startswith="hardware access-list tcam region"),)
            ),
            IdempotentCommandsRule(
                match_rules=(MatchRule(startswith="hardware profile tcam region"),)
            ),
        ],
    )
    lines = (
        HConfig.from_lines(
            driver,
            (
                "hardware access-list tcam region arp-ether 0",
                "hardware profile tcam region racl 0",
            ),
        )
        .remediation(
            HConfig.from_lines(
                driver,
                (
                    "hardware access-list tcam region arp-ether 256",
                    "hardware profile tcam region racl 512",
                ),
            )
        )
        .to_lines()
    )
    assert "hardware access-list tcam region arp-ether 256" in lines
    assert "hardware profile tcam region racl 512" in lines
    assert "no hardware access-list tcam region arp-ether 0" not in lines
    assert "no hardware profile tcam region racl 0" not in lines


def test_future_with_generic_config_uses_source_driver_idempotent_rules() -> None:
    running = HConfig.from_lines(
        Platform.HP_PROCURVE, ("aaa accounting update periodic 1",)
    )
    incoming = get_hconfig_fast_generic_load("aaa accounting update periodic 5")
    assert running.future(incoming).to_lines() == ("aaa accounting update periodic 5",)
