import pytest

from hier_config import HConfig
from hier_config.models import MatchRule, NegationRule, NegationStrategy, Platform
from hier_config.platforms.driver_base import HConfigDriverRules
from hier_config.platforms.generic.driver import HConfigDriverGeneric
from hier_config.utils import load_driver_rules

_SNMP_RULE = NegationRule(
    strategy=NegationStrategy.REGEX_SUB,
    match_rules=(MatchRule(startswith="snmp-server user "),),
    search=r"(no snmp-server user \S+).*",
    replace=r"\1",
)
_PREFIX_RULE = NegationRule(
    strategy=NegationStrategy.REGEX_SUB,
    match_rules=(MatchRule(startswith="ipv6 prefix-list "),),
    search=r"(no ipv6 prefix-list \S+ seq \d+).*",
    replace=r"\1",
)


@pytest.mark.parametrize(
    ("rule", "running", "generated", "expected"),
    (
        (
            _SNMP_RULE,
            ("snmp-server user admin auth sha secret",),
            (),
            ("no snmp-server user admin",),
        ),
        (
            _PREFIX_RULE,
            ("ipv6 prefix-list PL seq 1 permit 2801::/64 ge 65",),
            (),
            ("no ipv6 prefix-list PL seq 1",),
        ),
        (_SNMP_RULE, ("hostname router1",), (), ("no hostname router1",)),
        (
            _SNMP_RULE,
            (
                "snmp-server user admin auth sha secret",
                "snmp-server user monitor auth sha secret2",
            ),
            ("snmp-server user monitor auth sha secret2",),
            ("no snmp-server user admin",),
        ),
    ),
)
def test_negation_sub(
    rule: NegationRule,
    running: tuple[str, ...],
    generated: tuple[str, ...],
    expected: tuple[str, ...],
) -> None:
    driver = HConfigDriverGeneric()
    driver.rules = HConfigDriverRules(negation=[rule])
    assert (
        HConfig.from_lines(driver, running)
        .remediation(HConfig.from_lines(driver, generated))
        .to_lines()
        == expected
    )


def test_negation_sub_via_load_driver_rules() -> None:
    driver = load_driver_rules(
        {
            "negation_sub": [
                {
                    "lineage": [{"startswith": "snmp-server user "}],
                    "search": r"(no snmp-server user \S+).*",
                    "replace": r"\1",
                },
            ],
        },
        Platform.GENERIC,
    )
    assert HConfig.from_lines(
        driver, ("snmp-server user admin auth sha secret",)
    ).remediation(HConfig.from_lines(driver, ())).to_lines() == (
        "no snmp-server user admin",
    )
