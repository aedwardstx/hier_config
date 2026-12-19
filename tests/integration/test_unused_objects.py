import pytest

from hier_config import HConfig
from hier_config.models import (
    MatchRule,
    Platform,
    ReferenceLocation,
    UnusedObjectRule,
)
from hier_config.platforms.driver_base import HConfigDriverRules
from hier_config.platforms.generic.driver import HConfigDriverGeneric
from hier_config.utils import load_driver_rules

_ACL_REF = ReferenceLocation(
    match_rules=(MatchRule(startswith="interface "),),
    reference_re=r"\bipv4 access-group {name}\b",
)


def _acl_rule(name_re: str = r"^ipv4 access-list (?P<name>\S+)") -> UnusedObjectRule:
    return UnusedObjectRule(
        match_rules=(MatchRule(startswith="ipv4 access-list "),),
        name_re=name_re,
        reference_locations=(_ACL_REF,),
    )


def _make_driver(rules: list[UnusedObjectRule]) -> HConfigDriverGeneric:
    driver = HConfigDriverGeneric()
    driver.rules = HConfigDriverRules(unused_objects=rules)
    return driver


@pytest.mark.parametrize(
    ("rules", "lines", "expected"),
    (
        (
            [_acl_rule()],
            (
                "ipv4 access-list USED_ACL",
                " 10 permit tcp any any",
                "ipv4 access-list UNUSED_ACL",
                " 10 deny ipv4 any any",
                "interface GigabitEthernet0/0/0/0",
                " ipv4 access-group USED_ACL ingress",
            ),
            ["ipv4 access-list UNUSED_ACL"],
        ),
        (
            [_acl_rule()],
            (
                "ipv4 access-list MY_ACL",
                " 10 permit tcp any any",
                "interface GigabitEthernet0/0/0/0",
                " ipv4 access-group MY_ACL ingress",
            ),
            [],
        ),
        ([], ("hostname router1",), []),
        (
            [
                UnusedObjectRule(
                    match_rules=(MatchRule(startswith="route-policy "),),
                    name_re=r"^route-policy (?P<name>\S+)",
                    reference_locations=(
                        ReferenceLocation(
                            match_rules=(MatchRule(startswith="interface "),),
                            reference_re=r"\broute-policy {name}\b",
                        ),
                        ReferenceLocation(
                            match_rules=(MatchRule(startswith="router bgp"),),
                            reference_re=r"\broute-policy {name}\b",
                        ),
                    ),
                ),
            ],
            (
                "route-policy USED_IN_BGP",
                " pass",
                "route-policy UNUSED_POLICY",
                " drop",
                "router bgp 65000",
                " neighbor 10.0.0.1",
                "  route-policy USED_IN_BGP in",
            ),
            ["route-policy UNUSED_POLICY"],
        ),
        (
            [_acl_rule(r"^WILL_NOT_MATCH (?P<name>\S+)")],
            ("ipv4 access-list MY_ACL", " 10 permit tcp any any"),
            [],
        ),
    ),
)
def test_unused_objects(
    rules: list[UnusedObjectRule],
    lines: tuple[str, ...],
    expected: list[str],
) -> None:
    driver: HConfigDriverGeneric | Platform = (
        _make_driver(rules) if rules else Platform.GENERIC
    )
    config = HConfig.from_lines(driver, lines)
    assert [child.text for child in config.unused_objects()] == expected


def test_unused_objects_via_load_driver_rules() -> None:
    options: dict[str, object] = {
        "unused_objects": [
            {
                "lineage": [{"startswith": "ipv4 access-list "}],
                "name_re": r"^ipv4 access-list (?P<name>\S+)",
                "reference_locations": [
                    {
                        "lineage": [{"startswith": "interface "}],
                        "reference_re": r"\bipv4 access-group {name}\b",
                    },
                ],
            },
        ],
    }
    driver = load_driver_rules(options, Platform.CISCO_XR)
    config = HConfig.from_lines(
        driver,
        (
            "ipv4 access-list APPLIED_ACL",
            " 10 permit tcp any any",
            "ipv4 access-list ORPHAN_ACL",
            " 10 deny ipv4 any any",
            "interface GigabitEthernet0/0/0/0",
            " ipv4 access-group APPLIED_ACL ingress",
        ),
    )
    unused = [child.text for child in config.unused_objects()]
    assert "ipv4 access-list ORPHAN_ACL" in unused
    assert "ipv4 access-list APPLIED_ACL" not in unused
